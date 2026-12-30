/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/core/remotes/docker"
	remoteserrors "github.com/containerd/containerd/v2/core/remotes/errors"
	"github.com/distribution/reference"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

const (
	// streamUploadChunkSize is the default buffered PATCH size for streaming uploads.
	streamUploadChunkSize = 4 << 20

	// maxStreamUploadChunkSize caps the registry-negotiated OCI-Chunk-Min-Length.
	maxStreamUploadChunkSize = 64 << 20

	// maxUploadErrorBodyBytes bounds response error payloads read from a registry.
	maxUploadErrorBodyBytes = 4096

	// defaultStreamRetryBackoff is the base linear backoff between retry attempts.
	defaultStreamRetryBackoff = 500 * time.Millisecond

	// streamAbortTimeout bounds DELETE cleanup on an abandoned upload session.
	streamAbortTimeout = 5 * time.Second
)

// BlobStreamUpload uploads a Nydus full blob without a local content-store
// copy. A bounded buffer makes each PATCH replayable while the full stream is
// consumed only once. Finish supplies the digest unknown when POST begins.
type BlobStreamUpload struct {
	ctx          context.Context
	host         docker.RegistryHost
	location     *url.URL
	blobsURL     url.URL
	buffer       []byte
	chunkSize    int
	minChunkSize int
	offset       int64
	digester     digest.Digester
	size         int64
	retryBackoff time.Duration
	failed       error
	finished     bool
}

// NewBlobStreamUpload starts a chunked OCI blob upload session against ref's
// repository and returns a streaming writer that computes the digest inline.
func (p *Provider) NewBlobStreamUpload(ctx context.Context, ref string) (*BlobStreamUpload, error) {
	normalized, err := normalizeRef(ref)
	if err != nil {
		return nil, err
	}
	named, err := reference.ParseNormalizedNamed(normalized)
	if err != nil {
		return nil, err
	}

	repository := reference.Path(named)
	hosts, err := newRegistryHosts(p.Insecure(Target), p.PlainHTTP(Target), p.credFunc)(reference.Domain(named))
	if err != nil {
		return nil, err
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("no registry host for %q", ref)
	}

	host := hosts[0]
	ctx = docker.WithScope(ctx, fmt.Sprintf("repository:%s:pull,push", repository))
	start := &url.URL{
		Scheme: host.Scheme,
		Host:   host.Host,
		Path:   path.Join(host.Path, repository, "blobs/uploads") + "/",
	}
	upload := &BlobStreamUpload{
		ctx:          ctx,
		host:         host,
		location:     start,
		blobsURL:     url.URL{Scheme: host.Scheme, Host: host.Host, Path: path.Join(host.Path, repository, "blobs")},
		chunkSize:    streamUploadChunkSize,
		digester:     digest.SHA256.Digester(),
		retryBackoff: defaultStreamRetryBackoff,
	}

	resp, err := upload.startSession(start)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := upload.advance(resp); err != nil {
		return nil, err
	}
	if minimum := resp.Header.Get("OCI-Chunk-Min-Length"); minimum != "" {
		size, err := strconv.ParseUint(minimum, 10, 32)
		if err != nil || size == 0 || size > maxStreamUploadChunkSize {
			upload.Abort()
			return nil, fmt.Errorf("unsupported registry minimum chunk size %q", minimum)
		}
		upload.minChunkSize = int(size)
		upload.chunkSize = max(upload.chunkSize, upload.minChunkSize)
	}

	upload.buffer = make([]byte, 0, upload.chunkSize)
	return upload, nil
}

// startSession sends the initial POST /blobs/uploads/ with transient retries.
func (u *BlobStreamUpload) startSession(start *url.URL) (*http.Response, error) {
	var last error
	for attempt := 0; attempt < pushRetries; attempt++ {
		if attempt > 0 {
			if err := u.waitRetry(attempt); err != nil {
				return nil, err
			}
		}
		resp, err := u.request(http.MethodPost, start, nil, http.StatusAccepted, false)
		if err == nil {
			return resp, nil
		}
		if !isTransientPushError(err) {
			return nil, err
		}
		last = err
	}

	return nil, last
}

// Write buffers bytes, hashes them into the blob digest, and flushes full
// chunks to the registry via PATCH requests.
func (u *BlobStreamUpload) Write(p []byte) (int, error) {
	if u.finished {
		return 0, errors.New("blob upload already finished")
	}
	if u.failed != nil {
		return 0, u.failed
	}

	written := 0
	for len(p) > 0 {
		n := min(u.chunkSize-len(u.buffer), len(p))
		u.buffer = append(u.buffer, p[:n]...)
		_, _ = u.digester.Hash().Write(p[:n])
		u.size += int64(n)
		written += n
		p = p[n:]
		if len(u.buffer) == u.chunkSize {
			if err := u.flush(); err != nil {
				u.failed = err
				return written, err
			}
		}
	}

	return written, nil
}

// flush sends the buffered chunk via PATCH, querying the registry's accepted
// range and resuming on transient failures or range mismatches.
func (u *BlobStreamUpload) flush() error {
	if len(u.buffer) == 0 || len(u.buffer) < u.minChunkSize {
		return nil
	}

	start := u.offset
	end := u.offset + int64(len(u.buffer))
	recoverOffset := false
	probeEmptyRange := true
	var last error

	for attempt := 0; attempt < pushRetries; attempt++ {
		if attempt > 0 {
			if err := u.waitRetry(attempt); err != nil {
				return err
			}
		}
		if recoverOffset {
			if err := u.resumeOffset(end, probeEmptyRange); err != nil {
				if !isTransientPushError(err) {
					return err
				}
				last = err
				continue
			}
		}
		if u.offset == end {
			u.buffer = u.buffer[:0]
			return nil
		}

		payload := u.buffer[u.offset-start:]
		if len(payload) < u.minChunkSize {
			// Coalesce the remaining bytes with the next write, or send
			// them in the final PUT. Never PATCH an undersized slice.
			u.buffer = u.buffer[:copy(u.buffer, payload)]
			return nil
		}

		// Let the registry reject an ambiguous offset before we send the
		// body; the first byte may already have been acknowledged.
		expectContinue := recoverOffset && u.offset == 0 && probeEmptyRange
		resp, err := u.request(http.MethodPatch, u.location, payload, http.StatusAccepted, expectContinue)
		if err == nil {
			err = u.advance(resp)
			if err == nil && resp.Header.Get("Range") != "" {
				var offset int64
				offset, err = uploadOffset(resp.Header.Get("Range"))
				if err == nil && offset != end {
					err = fmt.Errorf("registry acknowledged incomplete chunk: got %d, want %d", offset, end)
				}
			}
			_ = resp.Body.Close()
			if err != nil {
				return err
			}
			u.offset = end
			u.buffer = u.buffer[:0]
			return nil
		}

		var status remoteserrors.ErrUnexpectedStatus
		if errors.As(err, &status) && status.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			probeEmptyRange = false
		}
		if !isTransientPushError(err) && (!errors.As(err, &status) || status.StatusCode != http.StatusRequestedRangeNotSatisfiable) {
			return err
		}
		last = err
		recoverOffset = true
	}

	return last
}

// resumeOffset queries the upload session's accepted byte offset via GET.
func (u *BlobStreamUpload) resumeOffset(end int64, tryZero bool) error {
	resp, err := u.request(http.MethodGet, u.location, nil, http.StatusNoContent, false)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if err := u.advance(resp); err != nil {
		return err
	}
	offset, err := uploadOffset(resp.Header.Get("Range"))
	if err != nil {
		return err
	}

	// Registries can return 0-0 both before and after accepting the first
	// byte. Try zero until a Content-Range starting there is rejected.
	if offset == 1 && u.offset == 0 && tryZero {
		offset = 0
	}
	if offset < u.offset || offset > end {
		return fmt.Errorf("registry upload offset %d outside buffered chunk [%d, %d]", offset, u.offset, end)
	}
	u.offset = offset
	return nil
}

// uploadOffset parses a registry "0-<last>" Range header into the next offset.
func uploadOffset(value string) (int64, error) {
	first, last, ok := strings.Cut(value, "-")
	end, err := strconv.ParseInt(last, 10, 64)
	if !ok || first != "0" || err != nil || end < 0 || end == math.MaxInt64 {
		return 0, fmt.Errorf("invalid registry upload Range %q", value)
	}

	return end + 1, nil
}

// Finish commits the registry upload and returns its OCI data-layer descriptor.
func (u *BlobStreamUpload) Finish() (ocispec.Descriptor, error) {
	if u.finished || u.failed != nil {
		return ocispec.Descriptor{}, errors.New("blob upload is not active")
	}
	if err := u.flush(); err != nil {
		u.failed = err
		return ocispec.Descriptor{}, err
	}

	dgst := u.digester.Digest()
	if err := u.commit(dgst); err != nil {
		u.failed = err
		return ocispec.Descriptor{}, err
	}
	u.finished = true

	return ocispec.Descriptor{
		MediaType: nydus.MediaTypeNydusBlob,
		Digest:    dgst,
		Size:      u.size,
		Annotations: map[string]string{
			nydus.LayerAnnotationUncompressed: dgst.String(),
			nydus.LayerAnnotationNydusBlob:    "true",
		},
	}, nil
}

// waitRetry pauses linearly between retry attempts or aborts on context cancel.
func (u *BlobStreamUpload) waitRetry(attempt int) error {
	backoff := u.retryBackoff
	if backoff <= 0 {
		backoff = defaultStreamRetryBackoff
	}
	timer := time.NewTimer(time.Duration(attempt) * backoff)
	defer timer.Stop()

	select {
	case <-u.ctx.Done():
		return u.ctx.Err()
	case <-timer.C:
		return nil
	}
}

// commit completes the upload session with PUT ?digest=... and verifies the
// committed blob when a response is lost or the session disappears.
func (u *BlobStreamUpload) commit(dgst digest.Digest) error {
	blobURL := u.blobsURL
	blobURL.Path = path.Join(blobURL.Path, dgst.String())
	start := u.offset
	tryZero := true
	var last error

	for attempt := 0; attempt < pushRetries; attempt++ {
		var status remoteserrors.ErrUnexpectedStatus
		if attempt > 0 {
			if err := u.waitRetry(attempt); err != nil {
				return err
			}
		}
		if attempt > 0 && u.offset < u.size {
			if err := u.resumeOffset(u.size, tryZero); err != nil {
				if errors.As(err, &status) && status.StatusCode == http.StatusNotFound {
					// A successful final PUT consumes the upload session.
					// The previous verification may have failed transiently.
					err = u.checkCommittedBlob(&blobURL, dgst)
					if err == nil {
						return nil
					}
				}
				if !isTransientPushError(err) {
					return errors.Join(last, err)
				}
				last = err
				continue
			}
		}

		finishURL := *u.location
		query := finishURL.Query()
		query.Set("digest", dgst.String())
		finishURL.RawQuery = query.Encode()

		remaining := u.buffer[u.offset-start:]
		expectContinue := attempt > 0 && u.offset == 0 && tryZero && len(remaining) != 0
		resp, err := u.request(http.MethodPut, &finishURL, remaining, http.StatusCreated, expectContinue)
		if err == nil {
			_ = resp.Body.Close()
			return checkStreamUploadDigest(resp, dgst)
		}
		last = err

		if u.offset < u.size && errors.As(err, &status) && status.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			tryZero = false
			continue
		}

		isNotFound := errors.As(err, &status) && status.StatusCode == http.StatusNotFound
		retry := isTransientPushError(err) && !isNotFound
		if !retry && !isNotFound {
			return err
		}

		// A lost response may follow a successful PUT that consumed the
		// session. Check the target repository, not the upload location.
		if err = u.checkCommittedBlob(&blobURL, dgst); err == nil {
			return nil
		}
		switch {
		case errors.As(err, &status) && status.StatusCode == http.StatusNotFound:
			if !retry {
				return last
			}
		case !isTransientPushError(err):
			return errors.Join(last, err)
		}
	}

	return last
}

// checkCommittedBlob verifies via HEAD that the blob landed in the target
// repository with the expected size and digest.
func (u *BlobStreamUpload) checkCommittedBlob(location *url.URL, dgst digest.Digest) error {
	resp, err := u.request(http.MethodHead, location, nil, http.StatusOK, false)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.ContentLength != u.size {
		return fmt.Errorf("registry blob size %d, expected %d", resp.ContentLength, u.size)
	}

	return checkStreamUploadDigest(resp, dgst)
}

// checkStreamUploadDigest validates an optional Docker-Content-Digest header.
func checkStreamUploadDigest(resp *http.Response, expected digest.Digest) error {
	if actual := resp.Header.Get("Docker-Content-Digest"); actual != "" && actual != expected.String() {
		return fmt.Errorf("registry committed digest %s, expected %s", actual, expected)
	}

	return nil
}

// Abort removes an unfinished upload session. It is safe to call after Finish.
func (u *BlobStreamUpload) Abort() {
	if u.finished || u.location == nil {
		return
	}

	// Cancellation stops streaming, but cleanup still needs a bounded request.
	cleanup := *u
	ctx, cancel := context.WithTimeout(context.WithoutCancel(u.ctx), streamAbortTimeout)
	defer cancel()
	cleanup.ctx = ctx

	resp, err := cleanup.request(http.MethodDelete, u.location, nil, http.StatusNoContent, false)
	if err == nil {
		_ = resp.Body.Close()
	}
	u.finished = true
}

// advance updates the upload session URL from a response Location header.
func (u *BlobStreamUpload) advance(resp *http.Response) error {
	location := resp.Header.Get("Location")
	if location == "" {
		return errors.New("registry upload response has no Location")
	}
	relative, err := url.Parse(location)
	if err != nil {
		return redactUploadError(err)
	}
	u.location = resp.Request.URL.ResolveReference(relative)
	return nil
}

// sameOrigin reports whether target shares scheme and host with the registry.
func (u *BlobStreamUpload) sameOrigin(target *url.URL) bool {
	return target != nil && target.Host == u.host.Host && target.Scheme == u.host.Scheme
}

// request sends one authenticated registry upload request while stripping
// credentials across cross-origin redirects and redacting signed URLs in errors.
func (u *BlobStreamUpload) request(method string, location *url.URL, body []byte, want int, expectContinue bool) (_ *http.Response, err error) {
	defer func() { err = redactUploadError(err) }()

	client := *u.host.Client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if check := u.host.Client.CheckRedirect; check != nil {
			if err := check(req, via); err != nil {
				return err
			}
		} else if len(via) >= 10 {
			return errors.New("too many registry upload redirects")
		}
		if !u.sameOrigin(req.URL) {
			for key := range u.host.Header {
				req.Header.Del(key)
			}
			for _, key := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Cookie2"} {
				req.Header.Del(key)
			}
		}
		return nil
	}

	for attempt := 0; attempt < 2; attempt++ {
		var bodyReader io.Reader = http.NoBody
		if len(body) > 0 {
			bodyReader = bytes.NewReader(body)
		}

		req, err := http.NewRequestWithContext(u.ctx, method, location.String(), bodyReader)
		if err != nil {
			return nil, err
		}
		if len(body) > 0 || method == http.MethodPatch || method == http.MethodPut {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		if expectContinue {
			req.Header.Set("Expect", "100-continue")
		}
		if method == http.MethodPatch || (method == http.MethodPut && len(body) > 0) {
			req.Header.Set("Content-Range", fmt.Sprintf("%d-%d", u.offset, u.offset+int64(len(body))-1))
		}

		// A registry may redirect an upload to signed object storage. Do
		// not forward credentials or custom headers across host/TLS changes.
		var authorizer docker.Authorizer
		if u.sameOrigin(req.URL) {
			for key, values := range u.host.Header {
				req.Header[key] = append([]string(nil), values...)
			}
			authorizer = u.host.Authorizer
		}
		if authorizer != nil {
			if err := authorizer.Authorize(u.ctx, req); err != nil {
				return nil, err
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && authorizer != nil && u.sameOrigin(resp.Request.URL) {
			if err := authorizer.AddResponses(u.ctx, []*http.Response{resp}); err != nil {
				_ = resp.Body.Close()
				return nil, err
			}
			_ = resp.Body.Close()
			continue
		}

		// Some Docker-compatible registries acknowledge PATCH with 204;
		// the same Location/Range checks still apply to that response.
		if resp.StatusCode != want && (method != http.MethodPatch || resp.StatusCode != http.StatusNoContent) {
			message, _ := io.ReadAll(io.LimitReader(resp.Body, maxUploadErrorBodyBytes))
			_ = resp.Body.Close()
			return nil, remoteserrors.ErrUnexpectedStatus{
				RequestMethod: method,
				RequestURL:    redactURLString(resp.Request.URL.String()),
				Status:        resp.Status,
				StatusCode:    resp.StatusCode,
				Body:          message,
			}
		}

		return resp, nil
	}

	return nil, errors.New("registry authentication failed")
}

// redactURLString strips userinfo, query parameters, and fragments from rawURL.
func redactURLString(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "<redacted>"
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}

// redactUploadError strips credentials and signed query parameters from
// transport and registry status errors without losing their typed causes.
func redactUploadError(err error) error {
	if err == nil {
		return nil
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		redacted := *urlErr
		redacted.URL = redactURLString(urlErr.URL)
		redacted.Err = redactUploadError(urlErr.Err)
		return &redacted
	}

	var statusErr remoteserrors.ErrUnexpectedStatus
	if errors.As(err, &statusErr) {
		statusErr.RequestURL = redactURLString(statusErr.RequestURL)
		return statusErr
	}

	return err
}
