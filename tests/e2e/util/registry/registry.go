// Package registry runs an in-process OCI distribution registry behind a
// fault-injecting proxy, so registry-backed tests need no docker and can
// make the backend misbehave on cue.
package registry

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	ggcr "github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// Registry is a plain-HTTP registry on 127.0.0.1 holding blobs on disk.
type Registry struct {
	// Host is host:port, as image references use it.
	Host string
	// URL is the base URL including the scheme, as the nydus registry
	// backend's addr takes it.
	URL string
	// Faults is applied to every request.
	Faults *Faults

	handler http.Handler
}

// Start starts a registry that lives until the test ends.
func Start(t testing.TB) *Registry {
	t.Helper()
	faults := &Faults{}
	blobs := ggcr.NewDiskBlobHandler(t.TempDir())

	handler := ggcr.New(
		ggcr.Logger(log.New(io.Discard, "", 0)),
		ggcr.WithBlobHandler(blobs),
	)

	stat, ok := blobs.(ggcr.BlobStatHandler)
	if !ok {
		t.Fatal("disk blob handler does not stat blobs")
	}

	srv := httptest.NewServer(faults.Wrap(suffixRanges(stat, handler)))
	t.Cleanup(srv.Close)

	return &Registry{
		Host:    strings.TrimPrefix(srv.URL, "http://"),
		URL:     srv.URL,
		Faults:  faults,
		handler: srv.Config.Handler,
	}
}

func (r *Registry) Serve(t testing.TB, l net.Listener) {
	t.Helper()
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: r.handler}}
	srv.Start()
	t.Cleanup(srv.Close)
}

// suffixRanges rewrites a suffix byte range of a blob GET into an explicit
// one before handing the request to next: the registry library only
// supports explicit ranges, and the backend discovers blob metadata with a
// suffix range.
func suffixRanges(blobs ggcr.BlobStatHandler, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		suffix, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes=-")
		if !ok || !IsBlobGet(r) {
			next.ServeHTTP(w, r)
			return
		}

		count, err := strconv.ParseInt(suffix, 10, 64)
		if err != nil || count <= 0 {
			http.Error(w, "invalid suffix range", http.StatusRequestedRangeNotSatisfiable)
			return
		}

		repo, digest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/"), "/blobs/")

		hash, err := v1.NewHash(digest)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		size, err := blobs.Stat(r.Context(), repo, hash)
		if err != nil {
			// Let the registry report its normal blob-not-found response.
			next.ServeHTTP(w, r)
			return
		}

		if size == 0 {
			w.Header().Set("Content-Range", "bytes */0")
			http.Error(w, "empty blob", http.StatusRequestedRangeNotSatisfiable)
			return
		}

		r = r.Clone(r.Context())
		r.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", max(0, size-count), size-1))
		next.ServeHTTP(w, r)
	})
}

// Ref returns the reference of repo:tag in this registry.
func (r *Registry) Ref(repo, tag string) string {
	return r.Host + "/" + repo + ":" + tag
}

// transientErrorMarkers are substrings indicating a retryable registry or transport error.
var transientErrorMarkers = []string{
	"internal server error",
	"501 not implemented",
	"502 bad gateway",
	"503 service unavailable",
	"504 gateway timeout",
	"too many requests",
	"toomanyrequests",
	"connection reset by peer",
	"connection refused",
	"unexpected eof",
	"i/o timeout",
	"tls handshake timeout",
	"timeout awaiting response headers",
	"server misbehaving",
	"no such host",
}

// IsTransientError reports whether output indicates a transient registry or
// transport failure worth retrying.
func IsTransientError(output []byte) bool {
	text := strings.ToLower(string(output))
	return slices.ContainsFunc(transientErrorMarkers, func(marker string) bool {
		return strings.Contains(text, marker)
	})
}
