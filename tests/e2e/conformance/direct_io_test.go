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
	directIOFile    = "files/ten_blocks"
	directBlockSize = 4096
	directReadSize  = 2 * directBlockSize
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
			path := filepath.Join(view.root(t), directIOFile)
			want := m.wantBytes(t, directIOFile)

			for _, r := range reads {
				t.Run(r.name, func(t *testing.T) {
					fd := r.open(t, path)
					buf := fstest.AlignedBuffer(t, 3*directBlockSize)

					for _, off := range []int{0, directBlockSize, 2 * directReadSize} {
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
		})
	}
}
