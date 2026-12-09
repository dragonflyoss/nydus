package fstest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type recordingTB struct {
	testing.TB
	failed bool
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Error(...any) { r.failed = true }

func (r *recordingTB) Errorf(string, ...any) { r.failed = true }

func (r *recordingTB) Fail() { r.failed = true }

func (r *recordingTB) FailNow() {
	r.failed = true
	runtime.Goexit()
}

func (r *recordingTB) Failed() bool { return r.failed }

func (r *recordingTB) Fatal(...any) { r.FailNow() }

func (r *recordingTB) Fatalf(string, ...any) { r.FailNow() }

func runWithRecorder(t *testing.T, fn func(tb testing.TB)) bool {
	t.Helper()
	rec := &recordingTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(rec)
	}()
	<-done

	return rec.failed
}

func TestVerifyMountLargeFileContentMismatch(t *testing.T) {
	t.Parallel()
	const (
		fileSize  = fullReadLimit + 8192
		tailOff   = fullReadLimit + 4096
		chunkSize = 4096
	)
	mtime := time.Unix(1700000000, 0)

	writeLarge := func(dir string, tailByte byte) string {
		path := filepath.Join(dir, "large.bin")
		f, err := os.Create(path)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.NoError(t, f.Truncate(fileSize)) {
			_ = f.Close()
			t.FailNow()
		}
		head := make([]byte, chunkSize)
		head[0] = 'H'
		if _, err := f.WriteAt(head, 0); !assert.NoError(t, err) {
			_ = f.Close()
			t.FailNow()
		}
		tail := make([]byte, chunkSize)
		tail[0] = tailByte
		if _, err := f.WriteAt(tail, tailOff); !assert.NoError(t, err) {
			_ = f.Close()
			t.FailNow()
		}
		if !assert.NoError(t, f.Close()) {
			t.FailNow()
		}
		if !assert.NoError(t, os.Chmod(path, 0o644)) {
			t.FailNow()
		}
		if !assert.NoError(t, os.Chtimes(path, mtime, mtime)) {
			t.FailNow()
		}

		return path
	}

	wantDir := t.TempDir()
	gotDir := t.TempDir()
	writeLarge(wantDir, 'A')
	writeLarge(gotDir, 'A')

	want := ScanSource(t, wantDir)
	assert.False(t, runWithRecorder(t, func(tb testing.TB) {
		VerifyMount(tb, gotDir, want, CompareOptions{Nlink: true})
	}), "identical >64MiB trees must pass VerifyMount")

	// Corrupt a single byte past 64 MiB while keeping all metadata identical.
	writeLarge(gotDir, 'B')
	assert.True(t, runWithRecorder(t, func(tb testing.TB) {
		VerifyMount(tb, gotDir, want, CompareOptions{Nlink: true})
	}), "content mismatch past 64 MiB must fail VerifyMount")
}
