package kernel

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	corruptReadTimeout  = 30 * time.Second
	corruptReadAttempts = 2
	corruptVictimFile   = "victim"
)

func TestCorruptImage(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "source")
	if !assert.NoError(t, os.MkdirAll(src, 0o755)) {
		t.FailNow()
	}
	if !assert.NoError(t, os.WriteFile(filepath.Join(src, corruptVictimFile), bytes.Repeat([]byte("nydus erofs lz4 "), 1<<16), 0o644)) {
		t.FailNow()
	}

	pristine := fixture.BuildImage(t, dir, src, layout)
	bootstrap, err := os.ReadFile(pristine.Bootstrap)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	var victim unix.Stat_t
	if !assert.NoError(t, unix.Stat(filepath.Join(mountEROFS(t, pristine.Bootstrap, pristine.Blobs), corruptVictimFile), &victim)) {
		t.FailNow()
	}

	lclusterOff, err := erofs.LclusterIndexOff(bootstrap, victim.Ino, 1)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	tests := []struct {
		name string
		blob bool
		off  int64
		size int
	}{
		{
			name: "RootInode",
			off:  erofs.InodeOff(bootstrap, erofs.RootNID(bootstrap)),
			size: erofs.InodeSlotSize,
		},
		{
			name: "LclusterIndex",
			off:  lclusterOff,
			size: erofs.LclusterIndexSize,
		},
		{
			name: "CompressedData",
			blob: true,
			off:  0,
			size: erofs.BlockSize,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			img := fixture.Copy(t, pristine)

			target := img.Bootstrap
			if tc.blob {
				target = img.Blob(t)
			}

			overwriteBytes(t, target, tc.off, tc.size, 0xff)

			mnt := filepath.Join(env.WorkDir(t), "mnt")
			if err := mount.TryEROFS(t, mnt, img.Bootstrap, img.Blobs); err != nil {
				t.Logf("mount rejected damaged image: %v", err)
				return
			}

			for range corruptReadAttempts {
				ctx, cancel := context.WithTimeout(t.Context(), corruptReadTimeout)
				err := exec.CommandContext(ctx, "cat", filepath.Join(mnt, corruptVictimFile)).Run()
				ctxErr := ctx.Err()
				cancel()

				if !assert.NoError(t, ctxErr) {
					t.FailNow()
				}

				var exitErr *exec.ExitError
				if assert.ErrorAs(t, err, &exitErr) {
					assert.Equal(t, 1, exitErr.ExitCode())
				}
			}

			// fstests generic/743: MADV_POPULATE_READ on a corrupt file must return
			// an error (EIO/EINVAL) promptly rather than looping VM_FAULT_RETRY.
			if tc.blob {
				fd, err := unix.Open(filepath.Join(mnt, "victim"), unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err == nil {
					defer func() { _ = unix.Close(fd) }()
					data, merr := unix.Mmap(fd, 0, 4096, unix.PROT_READ, unix.MAP_SHARED)
					if merr == nil {
						defer func() { _ = unix.Munmap(data) }()
						done := make(chan error, 1)
						go func() {
							// MADV_POPULATE_READ = 22 (Linux 5.14+).
							done <- unix.Madvise(data, 22)
						}()
						select {
						case err := <-done:
							assert.Error(t, err)
						case <-time.After(5 * time.Second):
							t.Fatal("kernel bug (fstests generic/743): MADV_POPULATE_READ hung >5s on corrupt compressed EROFS data (infinite VM_FAULT_RETRY loop)")
						}
					}
				}
			}
		})
	}
}

func overwriteBytes(t testing.TB, path string, off int64, size int, fill byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	_, writeErr := f.WriteAt(bytes.Repeat([]byte{fill}, size), off)
	closeErr := f.Close()
	if !assert.NoError(t, writeErr) || !assert.NoError(t, closeErr) {
		t.FailNow()
	}
}
