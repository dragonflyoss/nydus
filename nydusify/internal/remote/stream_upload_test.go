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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/remotes/docker"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
)

type mockUploadAuthorizer struct {
	added atomic.Int32
}

func (a *mockUploadAuthorizer) Authorize(_ context.Context, req *http.Request) error {
	req.Header.Set("Authorization", "Bearer synthetic-test-only")
	return nil
}

func (a *mockUploadAuthorizer) AddResponses(context.Context, []*http.Response) error {
	a.added.Add(1)
	return nil
}

type mockUploadErrorTransport struct {
	err error
}

func (tr mockUploadErrorTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == "storage.invalid" {
		return nil, tr.err
	}
	return http.DefaultTransport.RoundTrip(req)
}

func newTestStreamUpload(t *testing.T, rawURL string, credFunc CredentialFunc) (*Provider, *BlobStreamUpload, error) {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewProvider(Option{
		WorkDir:         t.TempDir(),
		TargetPlainHTTP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if credFunc != nil {
		provider.credFunc = credFunc
	}
	upload, err := provider.NewBlobStreamUpload(context.Background(), parsed.Host+"/snapshot:latest")
	if upload != nil {
		upload.retryBackoff = time.Millisecond
	}
	return provider, upload, err
}

func TestBlobStreamUpload_BoundedPatchesAndFinalDigest(t *testing.T) {
	var received bytes.Buffer
	var postAttempts, patches int
	var getHadContentType bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "user" || password != "secret" {
			w.Header().Set("WWW-Authenticate", "Basic realm=stream-test")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodPost:
			postAttempts++
			if postAttempts == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			assert.Equal(t, "/v2/snapshot/blobs/uploads/", r.URL.Path)
			w.Header().Set("Location", "/v2/snapshot/blobs/uploads/session")
			w.WriteHeader(http.StatusAccepted)
		case http.MethodPatch:
			patches++
			assert.GreaterOrEqual(t, r.ContentLength, int64(0))
			assert.LessOrEqual(t, r.ContentLength, int64(streamUploadChunkSize))
			assert.Equal(t, "application/octet-stream", r.Header.Get("Content-Type"))
			_, err := io.Copy(&received, r.Body)
			assert.NoError(t, err)
			w.Header().Set("Location", "/v2/snapshot/blobs/uploads/session")
			w.WriteHeader(http.StatusAccepted)
		case http.MethodGet, http.MethodHead:
			if r.Header.Get("Content-Type") != "" {
				getHadContentType = true
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPut:
			want := digest.FromBytes(received.Bytes())
			assert.Equal(t, want.String(), r.URL.Query().Get("digest"))
			w.Header().Set("Docker-Content-Digest", want.String())
			w.WriteHeader(http.StatusCreated)
		default:
			t.Errorf("unexpected method %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	provider, upload, err := newTestStreamUpload(t, server.URL, func(string) (string, string, error) {
		return "user", "secret", nil
	})
	assert.NoError(t, err)
	if err != nil {
		return
	}
	defer upload.Abort()

	data := append(bytes.Repeat([]byte("a"), streamUploadChunkSize), []byte("tail")...)
	_, err = io.Copy(upload, bytes.NewReader(data))
	assert.NoError(t, err)

	desc, err := upload.Finish()
	assert.NoError(t, err)
	assert.Equal(t, 2, postAttempts)
	assert.Equal(t, 2, patches)
	assert.False(t, getHadContentType)
	assert.Equal(t, int64(len(data)), desc.Size)
	assert.Equal(t, digest.FromBytes(data), desc.Digest)

	_, err = provider.ContentStore().Info(context.Background(), desc.Digest)
	assert.Error(t, err)
}

func TestBlobStreamUpload_RecoverAcknowledgedOffsets(t *testing.T) {
	tests := []struct {
		name       string
		accepted   int
		disconnect bool
	}{
		{name: "accepted 0 status error", accepted: 0, disconnect: false},
		{name: "accepted 1 status error", accepted: 1, disconnect: false},
		{name: "accepted 73 status error", accepted: 73, disconnect: false},
		{name: "accepted full chunk status error", accepted: streamUploadChunkSize, disconnect: false},
		{name: "accepted 0 disconnect", accepted: 0, disconnect: true},
		{name: "accepted 1 disconnect", accepted: 1, disconnect: true},
		{name: "accepted 73 disconnect", accepted: 73, disconnect: true},
		{name: "accepted full chunk disconnect", accepted: streamUploadChunkSize, disconnect: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var received bytes.Buffer
			failed := false
			queries := 0

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/v2/snapshot/blobs/uploads/session")
				if received.Len() > 0 {
					w.Header().Set("Range", fmt.Sprintf("0-%d", received.Len()-1))
				} else {
					w.Header().Set("Range", "0-0")
				}

				switch r.Method {
				case http.MethodPost:
					w.WriteHeader(http.StatusAccepted)
				case http.MethodGet:
					assert.Empty(t, r.Header.Get("Content-Type"))
					queries++
					w.WriteHeader(http.StatusNoContent)
				case http.MethodPatch:
					wantRange := fmt.Sprintf("%d-%d", received.Len(), received.Len()+int(r.ContentLength)-1)
					if r.Header.Get("Content-Range") != wantRange {
						w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
						return
					}
					data, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						return
					}
					if !failed {
						received.Write(data[:tc.accepted])
						failed = true
						if tc.disconnect {
							connection, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
								return
							}
							_ = connection.Close()
							return
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					received.Write(data)
					w.Header().Set("Range", fmt.Sprintf("0-%d", received.Len()-1))
					w.WriteHeader(http.StatusAccepted)
				case http.MethodPut:
					assert.Equal(t, digest.FromBytes(received.Bytes()).String(), r.URL.Query().Get("digest"))
					w.WriteHeader(http.StatusCreated)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			defer server.Close()

			_, upload, err := newTestStreamUpload(t, server.URL, nil)
			assert.NoError(t, err)
			if err != nil {
				return
			}
			defer upload.Abort()

			input := bytes.Repeat([]byte("abcdefgh"), streamUploadChunkSize/8)
			_, err = upload.Write(input)
			assert.NoError(t, err)
			_, err = upload.Finish()
			assert.NoError(t, err)
			assert.Greater(t, queries, 0)
			assert.Equal(t, input, received.Bytes())
		})
	}
}

func TestBlobStreamUpload_RespectMinimumWhenResuming(t *testing.T) {
	const minimum = streamUploadChunkSize + 1024

	tests := []struct {
		name          string
		size          int
		acceptedPatch int
		acceptedPut   int
		wantPatches   int
	}{
		{name: "empty first patch", size: minimum + 17, acceptedPatch: 0, acceptedPut: -1, wantPatches: 2},
		{name: "one byte first patch", size: minimum, acceptedPatch: 1, acceptedPut: -1, wantPatches: 2},
		{name: "coalesce partial patch", size: minimum + 137, acceptedPatch: 73, acceptedPut: -1, wantPatches: 2},
		{name: "partial final put", size: minimum, acceptedPatch: minimum - 17, acceptedPut: 3, wantPatches: 1},
		{name: "one byte final put", size: 17, acceptedPatch: -1, acceptedPut: 1, wantPatches: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pattern := []byte("0123456789abcdef")
			input := bytes.Repeat(pattern, (tc.size+len(pattern)-1)/len(pattern))[:tc.size]
			wantDigest := digest.FromBytes(input)

			var received bytes.Buffer
			patches := 0
			queries := 0
			failedPut := false

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/upload")
				w.Header().Set("Range", fmt.Sprintf("0-%d", max(0, received.Len()-1)))

				switch r.Method {
				case http.MethodPost:
					w.Header().Set("OCI-Chunk-Min-Length", strconv.Itoa(minimum))
					w.WriteHeader(http.StatusAccepted)
				case http.MethodGet:
					queries++
					w.WriteHeader(http.StatusNoContent)
				case http.MethodHead:
					w.WriteHeader(http.StatusNotFound)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				case http.MethodPatch, http.MethodPut:
					if r.Method == http.MethodPatch {
						patches++
						if r.ContentLength < minimum {
							t.Errorf("undersized PATCH: %d < %d", r.ContentLength, minimum)
							w.WriteHeader(http.StatusBadRequest)
							return
						}
					}
					if r.ContentLength > 0 {
						start := int64(received.Len())
						if r.Header.Get("Content-Range") != fmt.Sprintf("%d-%d", start, start+r.ContentLength-1) {
							w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
							return
						}
					}
					data, err := io.ReadAll(r.Body)
					if err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					if r.Method == http.MethodPatch {
						if patches == 1 && tc.acceptedPatch >= 0 {
							received.Write(data[:tc.acceptedPatch])
							w.WriteHeader(http.StatusServiceUnavailable)
							return
						}
						received.Write(data)
						w.Header().Set("Range", fmt.Sprintf("0-%d", received.Len()-1))
						w.WriteHeader(http.StatusAccepted)
						return
					}
					if !failedPut && tc.acceptedPut >= 0 {
						failedPut = true
						received.Write(data[:tc.acceptedPut])
						w.WriteHeader(http.StatusServiceUnavailable)
						return
					}
					received.Write(data)
					if r.URL.Query().Get("digest") != wantDigest.String() || !bytes.Equal(input, received.Bytes()) {
						t.Error("final PUT did not commit the original payload")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusCreated)
				default:
					t.Errorf("unexpected method %s", r.Method)
					w.WriteHeader(http.StatusMethodNotAllowed)
				}
			}))
			defer server.Close()

			_, upload, err := newTestStreamUpload(t, server.URL, nil)
			assert.NoError(t, err)
			if err != nil {
				return
			}
			defer upload.Abort()

			_, err = upload.Write(input)
			assert.NoError(t, err)
			desc, err := upload.Finish()
			assert.NoError(t, err)
			assert.Equal(t, wantDigest, desc.Digest)
			assert.Equal(t, int64(len(input)), desc.Size)
			assert.Equal(t, tc.wantPatches, patches)
			assert.Greater(t, queries, 0)
		})
	}
}

func TestBlobStreamUpload_CommitRecovery(t *testing.T) {
	payload := []byte("packed snapshot")
	dgst := digest.FromBytes(payload)

	tests := []struct {
		name   string
		mode   string
		expect func(t *testing.T, desc ocispec.Descriptor, err error, patches, puts, heads int)
	}{
		{
			name: "already committed after disconnect",
			mode: "committed",
			expect: func(t *testing.T, desc ocispec.Descriptor, err error, patches, puts, heads int) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(dgst, desc.Digest)
				assert.Equal(int64(len(payload)), desc.Size)
				assert.Equal(1, patches)
				assert.Equal(1, puts)
				assert.Equal(1, heads)
			},
		},
		{
			name: "retry after transient failure when blob not yet committed",
			mode: "retry",
			expect: func(t *testing.T, desc ocispec.Descriptor, err error, patches, puts, heads int) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(dgst, desc.Digest)
				assert.Equal(1, patches)
				assert.Equal(2, puts)
				assert.Equal(1, heads)
			},
		},
		{
			name: "fail immediately on dead session 404 without repeated retries",
			mode: "dead-session",
			expect: func(t *testing.T, _ ocispec.Descriptor, err error, patches, puts, heads int) {
				assert := assert.New(t)
				assert.Error(err)
				assert.Equal(1, patches)
				assert.Equal(1, puts)
				assert.Equal(1, heads)
			},
		},
		{
			name: "reject committed blob with wrong size",
			mode: "wrong-size",
			expect: func(t *testing.T, _ ocispec.Descriptor, err error, patches, puts, heads int) {
				assert := assert.New(t)
				assert.ErrorContains(err, "blob size")
				assert.Equal(1, patches)
				assert.Equal(1, puts)
				assert.Equal(1, heads)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var patches, puts, heads int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method {
				case http.MethodPost:
					w.Header().Set("Location", "/session")
					w.WriteHeader(http.StatusAccepted)
				case http.MethodPatch:
					patches++
					w.Header().Set("Location", "/session")
					w.WriteHeader(http.StatusAccepted)
				case http.MethodPut:
					puts++
					assert.Equal(t, dgst.String(), r.URL.Query().Get("digest"))
					assert.Equal(t, int64(0), r.ContentLength)
					switch {
					case puts == 1 && tc.mode == "committed":
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
					case tc.mode == "dead-session":
						w.WriteHeader(http.StatusNotFound)
					case puts == 1:
						w.WriteHeader(http.StatusServiceUnavailable)
					default:
						w.WriteHeader(http.StatusCreated)
					}
				case http.MethodHead:
					heads++
					assert.Equal(t, "/v2/snapshot/blobs/"+dgst.String(), r.URL.Path)
					assert.Empty(t, r.Header.Get("Content-Type"))
					if tc.mode == "retry" || tc.mode == "dead-session" {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					size := len(payload)
					if tc.mode == "wrong-size" {
						size++
					}
					w.Header().Set("Content-Length", strconv.Itoa(size))
					w.Header().Set("Docker-Content-Digest", dgst.String())
					w.WriteHeader(http.StatusOK)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected method %s", r.Method)
				}
			}))
			defer server.Close()

			_, upload, err := newTestStreamUpload(t, server.URL, nil)
			assert.NoError(t, err)
			if err != nil {
				return
			}
			defer upload.Abort()

			_, err = upload.Write(payload)
			assert.NoError(t, err)
			desc, err := upload.Finish()
			tc.expect(t, desc, err, patches, puts, heads)
		})
	}
}

func TestBlobStreamUpload_CommitRecoveryWithFinalBytes(t *testing.T) {
	payload := []byte("packed snapshot")
	dgst := digest.FromBytes(payload)
	var heads atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			w.Header().Set("Location", "/upload")
			w.Header().Set("OCI-Chunk-Min-Length", "1024")
			w.WriteHeader(http.StatusAccepted)
		case http.MethodPut:
			data, err := io.ReadAll(r.Body)
			assert.NoError(t, err)
			assert.Equal(t, payload, data)
			assert.Equal(t, dgst.String(), r.URL.Query().Get("digest"))
			w.WriteHeader(http.StatusServiceUnavailable)
		case http.MethodHead:
			if heads.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("Docker-Content-Digest", dgst.String())
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	_, upload, err := newTestStreamUpload(t, server.URL, nil)
	assert.NoError(t, err)
	if err != nil {
		return
	}
	defer upload.Abort()

	_, err = upload.Write(payload)
	assert.NoError(t, err)
	desc, err := upload.Finish()
	assert.NoError(t, err)
	assert.Equal(t, dgst, desc.Digest)
	assert.Equal(t, int64(len(payload)), desc.Size)
	assert.Equal(t, int32(2), heads.Load())
}

func TestBlobStreamUpload_NegotiateMinimumChunk(t *testing.T) {
	validMin := strconv.Itoa(2 * streamUploadChunkSize)

	tests := []struct {
		name    string
		minimum string
		valid   bool
	}{
		{name: "valid negotiated minimum", minimum: validMin, valid: true},
		{name: "non-numeric minimum", minimum: "invalid", valid: false},
		{name: "zero minimum", minimum: "0", valid: false},
		{name: "oversized minimum", minimum: "4294967295", valid: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/upload")
				switch r.Method {
				case http.MethodPost:
					w.Header().Set("OCI-Chunk-Min-Length", tc.minimum)
					w.WriteHeader(http.StatusAccepted)
				case http.MethodPatch:
					assert.Equal(t, int64(2*streamUploadChunkSize), r.ContentLength)
					assert.Equal(t, fmt.Sprintf("0-%d", 2*streamUploadChunkSize-1), r.Header.Get("Content-Range"))
					_, _ = io.Copy(io.Discard, r.Body)
					w.WriteHeader(http.StatusAccepted)
				case http.MethodPut:
					w.WriteHeader(http.StatusCreated)
				case http.MethodDelete:
					w.WriteHeader(http.StatusNoContent)
				}
			}))
			defer server.Close()

			_, upload, err := newTestStreamUpload(t, server.URL, nil)
			if !tc.valid {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			defer upload.Abort()

			_, err = io.Copy(upload, strings.NewReader(strings.Repeat("x", 2*streamUploadChunkSize)))
			assert.NoError(t, err)
			_, err = upload.Finish()
			assert.NoError(t, err)
		})
	}
}

func TestBlobStreamUpload_RedirectCredentialBoundary(t *testing.T) {
	policyErr := errors.New("redirect rejected by caller")

	tests := []struct {
		name              string
		mode              string
		foreignStatus     int
		wantErr           error
		wantAnyErr        bool
		wantAuthForwarded bool
		wantAuthChallenge int32
	}{
		{name: "same origin retains credentials", mode: "same-origin", wantAuthForwarded: true},
		{name: "other port strips credentials", mode: "other-port", wantAuthForwarded: false},
		{name: "tls downgrade strips credentials", mode: "tls-downgrade", wantAuthForwarded: false},
		{name: "foreign 401 does not feed registry authorizer", mode: "other-port", foreignStatus: http.StatusUnauthorized, wantAnyErr: true, wantAuthChallenge: 0},
		{name: "custom redirect policy enforced", mode: "custom-policy", wantErr: policyErr},
		{name: "redirect loop rejected", mode: "loop", wantAnyErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			seen := make(chan http.Header, 1)
			destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Header.Clone()
				if tc.foreignStatus != 0 {
					w.Header().Set("WWW-Authenticate", "Bearer realm=foreign")
					w.WriteHeader(tc.foreignStatus)
					return
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer destination.Close()

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/done" {
					seen <- r.Header.Clone()
					w.WriteHeader(http.StatusAccepted)
					return
				}
				location := destination.URL
				if tc.mode == "same-origin" {
					location = "/done"
				}
				if tc.mode == "loop" {
					location = "/loop"
				}
				http.Redirect(w, r, location, http.StatusTemporaryRedirect)
			})
			origin := httptest.NewUnstartedServer(handler)
			if tc.mode == "tls-downgrade" {
				origin.StartTLS()
			} else {
				origin.Start()
			}
			defer origin.Close()

			address, err := url.Parse(origin.URL)
			assert.NoError(t, err)
			client := origin.Client()
			if tc.mode == "custom-policy" {
				client.CheckRedirect = func(*http.Request, []*http.Request) error { return policyErr }
			}

			auth := &mockUploadAuthorizer{}
			upload := &BlobStreamUpload{
				ctx: context.Background(),
				host: docker.RegistryHost{
					Host:       address.Host,
					Scheme:     address.Scheme,
					Client:     client,
					Authorizer: auth,
					Header:     http.Header{"X-Registry-Secret": {"synthetic"}},
				},
			}

			resp, err := upload.request(http.MethodPatch, address, []byte("data"), http.StatusAccepted, false)
			if tc.wantErr != nil || tc.wantAnyErr {
				assert.Error(t, err)
				if tc.wantErr != nil {
					assert.ErrorIs(t, err, tc.wantErr)
				}
				assert.Equal(t, tc.wantAuthChallenge, auth.added.Load())
				return
			}

			assert.NoError(t, err)
			assert.NoError(t, resp.Body.Close())
			headers := <-seen
			assert.Equal(t, tc.wantAuthForwarded, headers.Get("Authorization") != "")
			assert.Equal(t, tc.wantAuthForwarded, headers.Get("X-Registry-Secret") != "")
			if tc.mode != "custom-policy" {
				assert.Nil(t, client.CheckRedirect)
			}
		})
	}
}

func TestBlobStreamUpload_RedactSignedLocations(t *testing.T) {
	const signed = "https://synthetic-user:synthetic-password@storage.invalid/blob?signature=synthetic-signature#synthetic-fragment"
	secrets := []string{"synthetic-user", "synthetic-password", "synthetic-signature", "synthetic-fragment", "signature="}

	t.Run("transport errors redact direct and redirected signed urls", func(t *testing.T) {
		for _, redirect := range []bool{false, true} {
			t.Run(fmt.Sprintf("redirect=%t", redirect), func(t *testing.T) {
				location, err := url.Parse(signed)
				assert.NoError(t, err)
				transportErr := &url.Error{Op: "write", URL: signed, Err: context.DeadlineExceeded}
				client := &http.Client{Transport: mockUploadErrorTransport{err: transportErr}}
				if redirect {
					origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						http.Redirect(w, r, signed, http.StatusTemporaryRedirect)
					}))
					defer origin.Close()
					location, err = url.Parse(origin.URL)
					assert.NoError(t, err)
				}

				upload := &BlobStreamUpload{ctx: context.Background(), host: docker.RegistryHost{Client: client}}
				resp, err := upload.request(http.MethodPatch, location, []byte("data"), http.StatusAccepted, false)
				if resp != nil {
					assert.NoError(t, resp.Body.Close())
				}

				assert.ErrorIs(t, err, context.DeadlineExceeded)
				var urlErr *url.Error
				assert.ErrorAs(t, err, &urlErr)
				assert.True(t, urlErr.Timeout())
				for _, secret := range secrets {
					assert.NotContains(t, err.Error(), secret)
				}
				assert.Contains(t, err.Error(), "storage.invalid/blob")
				assert.Equal(t, signed, transportErr.URL)
			})
		}
	})

	t.Run("transient status transport redacts redirected signed query on GET and HEAD", func(t *testing.T) {
		storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer storage.Close()

		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, storage.URL+"/blob?signature=synthetic-signature", http.StatusTemporaryRedirect)
		}))
		defer origin.Close()

		location, err := url.Parse(origin.URL + "/upload")
		assert.NoError(t, err)
		client := &http.Client{Transport: transientStatusTransport{RoundTripper: origin.Client().Transport}}
		upload := &BlobStreamUpload{ctx: context.Background(), host: docker.RegistryHost{Client: client}}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			resp, err := upload.request(method, location, nil, http.StatusNoContent, false)
			if resp != nil {
				assert.NoError(t, resp.Body.Close())
			}
			assert.Error(t, err)
			assert.NotContains(t, err.Error(), "synthetic-signature")
			assert.NotContains(t, err.Error(), "signature=")
		}
	})

	t.Run("location parse error redacts signed location", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, "http://registry.invalid/upload", nil)
		assert.NoError(t, err)

		upload := &BlobStreamUpload{}
		err = upload.advance(&http.Response{
			Request: req,
			Header:  http.Header{"Location": {":invalid?signature=synthetic-signature"}},
		})
		assert.Error(t, err)
		assert.NotContains(t, err.Error(), "signature")
		assert.Nil(t, upload.location)
	})
}

func TestBlobStreamUpload_AbortAfterCancellation(t *testing.T) {
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodDelete, r.Method)
		assert.Empty(t, r.Header.Get("Content-Type"))
		deletes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	location, err := url.Parse(server.URL + "/upload/session")
	assert.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	upload := &BlobStreamUpload{
		ctx:      ctx,
		host:     docker.RegistryHost{Client: server.Client()},
		location: location,
	}
	upload.Abort()
	upload.Abort()

	assert.True(t, upload.finished)
	assert.Equal(t, int32(1), deletes.Load())
	assert.ErrorIs(t, upload.ctx.Err(), context.Canceled)
}
