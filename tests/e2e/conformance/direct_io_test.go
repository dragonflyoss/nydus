package conformance

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	directIOFile      = "files/ten_blocks"
	directLargeIOFile = "files/large_256k"
	directBlockSize   = 4096
	directReadSize    = 2 * directBlockSize
)

func testDirectIO(t *testing.T, m *mounted) {
	openSetDirect := func(t *testing.T, path string) int {
		t.Helper()
		fd := openRO(t, path)
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags|unix.O_DIRECT); !assert.NoError(t, err) {
			t.FailNow()
		}

		return fd
	}

	readDirect := func(t *testing.T, read func(int, []byte, int64) (int, error), fd int, buf []byte, off int64) int {
		t.Helper()
		n, err := read(fd, buf, off)
		if errors.Is(err, fstest.ErrIOUringUnavailable) {
			env.Skipf(t, "%v", err)
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		return n
	}

	reads := []struct {
		name string
		open func(t *testing.T, path string) int
		read func(fd int, buf []byte, off int64) (int, error)
	}{
		{name: "Pread", open: openDirect, read: unix.Pread},
		{name: "SetFlag", open: openSetDirect, read: unix.Pread},
		{name: "AIO", open: openDirect, read: fstest.AIORead},
		{name: "IoUring", open: openDirect, read: fstest.IOUringRead},
	}

	targets := []struct {
		name    string
		relPath string
		offsets []int
	}{
		{
			name:    "SmallTenBlocks",
			relPath: directIOFile,
			offsets: []int{0, directBlockSize, 2 * directReadSize},
		},
		{
			// > 64 KiB file crosses multiple big-pcluster boundaries in z_erofs
			// (non-fragment path, exercising z_erofs_direct_IO / page-cache fallback).
			name:    "LargeBigPcluster256K",
			relPath: directLargeIOFile,
			offsets: []int{0, directBlockSize, 60 * 1024, 64 * 1024, 124 * 1024},
		},
	}

	views := []struct {
		name string
		root func(t *testing.T) string
	}{
		{name: "Mount", root: func(*testing.T) string { return m.Root }},
		{name: "Overlay", root: func(t *testing.T) string { return mount.Overlay(t, m.Root) }},
	}

	for _, view := range views {
		t.Run(view.name, func(t *testing.T) {
			t.Parallel()
			root := view.root(t)

			for _, target := range targets {
				t.Run(target.name, func(t *testing.T) {
					path := filepath.Join(root, target.relPath)
					want := m.wantBytes(t, target.relPath)

					for _, r := range reads {
						t.Run(r.name, func(t *testing.T) {
							fd := r.open(t, path)
							buf := fstest.AlignedBuffer(t, 3*directBlockSize)

							for _, off := range target.offsets {
								n := readDirect(t, r.read, fd, buf[:directReadSize], int64(off))
								if !assert.Equal(t, directReadSize, n) {
									t.FailNow()
								}

								assert.True(t, bytes.Equal(want[off:off+directReadSize], buf[:n]))
							}

							n := readDirect(t, r.read, fd, buf, int64(len(want)-directBlockSize))
							if !assert.Equal(t, directBlockSize, n) {
								t.FailNow()
							}

							assert.True(t, bytes.Equal(want[len(want)-directBlockSize:], buf[:n]))
						})
					}

					t.Run("UnalignedOffsetAndLength", func(t *testing.T) {
						fd := openDirect(t, path)
						buf := fstest.AlignedBuffer(t, 2*directBlockSize)
						// Unaligned offset & length: block-backed kernel EROFS mounts
						// (Kernel, NBD, ublk) return EINVAL, while z_erofs page-cache
						// fallback and FUSE/Fileio succeed and must return exact bytes.
						// Never silently accept EINVAL on FUSE or Fileio.
						const unalignedOff = 137
						const unalignedLen = 5003
						n, err := unix.Pread(fd, buf[:unalignedLen], unalignedOff)
						_, isFUSE := m.adapter.(mount.FUSE)
						_, isFileio := m.adapter.(mount.Fileio)
						if !isFUSE && !isFileio {
							// Block-backed kernel EROFS mounts reject unaligned O_DIRECT
							// with EINVAL; z_erofs page-cache fallback falls through and
							// must return the exact bytes.
							if errors.Is(err, unix.EINVAL) {
								return
							}
						}
						if !assert.NoError(t, err) || !assert.Equal(t, unalignedLen, n) {
							t.FailNow()
						}
						assert.True(t, bytes.Equal(want[unalignedOff:unalignedOff+unalignedLen], buf[:n]))
					})
				})
			}
		})
	}
}
