package fstest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func writeLargeSparseFile(t *testing.T, dir string, tailByte byte) {
	t.Helper()
	require := require.New(t)
	const (
		fileSize  = fullReadLimit + 8192
		tailOff   = fullReadLimit + 4096
		chunkSize = 4096
	)
	mtime := time.Unix(1700000000, 0)

	path := filepath.Join(dir, "large.bin")
	f, err := os.Create(path)
	require.NoError(err)
	defer func() { _ = f.Close() }()

	require.NoError(f.Truncate(fileSize))
	head := make([]byte, chunkSize)
	head[0] = 'H'
	_, err = f.WriteAt(head, 0)
	require.NoError(err)

	tail := make([]byte, chunkSize)
	tail[0] = tailByte
	_, err = f.WriteAt(tail, tailOff)
	require.NoError(err)

	require.NoError(f.Close())
	require.NoError(os.Chmod(path, 0o644))
	require.NoError(os.Chtimes(path, mtime, mtime))
}

func TestVerifyMountLargeFileContentMismatch(t *testing.T) {
	t.Parallel()
	wantDir := t.TempDir()
	gotDir := t.TempDir()
	writeLargeSparseFile(t, wantDir, 'A')
	want := ScanSource(t, wantDir)

	tests := []struct {
		name     string
		tailByte byte
		wantFail bool
	}{
		{name: "identical past 64MiB passes", tailByte: 'A', wantFail: false},
		{name: "single byte mismatch past 64MiB fails", tailByte: 'B', wantFail: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			writeLargeSparseFile(t, gotDir, tc.tailByte)
			failed := runWithRecorder(t, func(tb testing.TB) {
				VerifyMount(tb, gotDir, want, CompareOptions{Nlink: true})
			})
			assert.Equal(t, tc.wantFail, failed)
		})
	}
}
