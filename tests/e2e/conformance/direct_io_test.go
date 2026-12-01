package conformance

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

// directReads are the ways a program gets a file read with O_DIRECT: the
// flag given to open(2) or set later with fcntl(2), as nginx does for
// "directio", and the read issued by pread(2), Linux native AIO or io_uring.
var directReads = []struct {
	name string
	open func(t *testing.T, path string) int
	read func(t *testing.T, fd int, buf []byte, off int64) (int, error)
}{
	{name: "Pread", open: openDirect, read: pread},
	{name: "SetFlag", open: openSetDirect, read: pread},
	{name: "AIO", open: openDirect, read: aioRead},
	{name: "IoUring", open: openDirect, read: uringRead},
}

// testDirectIO reads a file with O_DIRECT on the mount, and through an
// overlay over the mount, which is how a container sees its image.
//
// Kernel EROFS does not read a compressed file directly and fails the open
// with EINVAL. An overlay over it lets fcntl(2) set the flag and fails the
// read instead. Neither is a fault of the image, so such a file is not read.
func testDirectIO(t *testing.T, m *mounted) {
	rel := "files/ten_blocks"

	for _, view := range []struct {
		name string
		root func(t *testing.T) string
	}{
		{name: "Mount", root: func(*testing.T) string { return m.Root }},
		{name: "Overlay", root: func(t *testing.T) string { return overlayOver(t, m.Root) }},
	} {
		t.Run(view.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(view.root(t), rel)
			if !m.directIO(path) {
				t.Skip("kernel EROFS does not read a compressed file directly")
			}

			want := m.wantBytes(t, rel)
			for _, r := range directReads {
				t.Run(r.name, func(t *testing.T) {
					fd := r.open(t, path)
					buf := alignedBuffer(t, 3*4096)

					for _, off := range []int{0, 4096, 8192 * 2} {
						n, err := r.read(t, fd, buf[:8192], int64(off))
						if !assert.NoError(t, err) || !assert.Equal(t, 8192, n) {
							t.FailNow()
						}

						assert.True(t, bytes.Equal(want[off:off+8192], buf[:n]))
					}

					// A read across the end of the file is short.
					n, err := r.read(t, fd, buf, int64(len(want)-4096))
					if !assert.NoError(t, err) || !assert.Equal(t, 4096, n) {
						t.FailNow()
					}

					assert.True(t, bytes.Equal(want[len(want)-4096:], buf[:n]))
				})
			}
		})
	}
}

// overlayOver mounts an overlay whose only lower directory is lower, with
// the options a container runtime gives it, and returns its root.
func overlayOver(t *testing.T, lower string) string {
	t.Helper()
	env.MustHaveRoot(t)
	env.MustHaveFilesystem(t, "overlay")

	// The upper directory cannot be on overlayfs, which the work directory
	// of a test run in a container is.
	dir := env.WorkDir(t)
	rw, merged := filepath.Join(dir, "rw"), filepath.Join(dir, "merged")
	if !assert.NoError(t, os.Mkdir(rw, 0o755)) || !assert.NoError(t, os.Mkdir(merged, 0o755)) ||
		!assert.NoError(t, unix.Mount("tmpfs", rw, "tmpfs", 0, "")) {
		t.FailNow()
	}

	t.Cleanup(func() { mount.Unmount(rw) })

	upper, work := filepath.Join(rw, "upper"), filepath.Join(rw, "work")
	if !assert.NoError(t, os.Mkdir(upper, 0o755)) || !assert.NoError(t, os.Mkdir(work, 0o755)) {
		t.FailNow()
	}

	opts := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + ",index=off"
	if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
		t.FailNow()
	}

	t.Cleanup(func() { mount.Unmount(merged) })

	return merged
}

func openSetDirect(t *testing.T, path string) int {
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

func pread(_ *testing.T, fd int, buf []byte, off int64) (int, error) {
	return unix.Pread(fd, buf, off)
}

// aioRead is pread(2) through the Linux native AIO interface.
func aioRead(_ *testing.T, fd int, buf []byte, off int64) (int, error) {
	var ctx uintptr
	if _, _, errno := unix.Syscall(unix.SYS_IO_SETUP, 1, uintptr(unsafe.Pointer(&ctx)), 0); errno != 0 {
		return 0, errno
	}

	defer func() { _, _, _ = unix.Syscall(unix.SYS_IO_DESTROY, ctx, 0, 0) }()

	// struct iocb; opcode 0 is IOCB_CMD_PREAD.
	cb := struct {
		data         uint64
		key, rwFlags uint32
		opcode       uint16
		prio         int16
		fd           uint32
		buf, nbytes  uint64
		offset       int64
		reserved     uint64
		flags, resfd uint32
	}{fd: uint32(fd), buf: uint64(uintptr(unsafe.Pointer(&buf[0]))), nbytes: uint64(len(buf)), offset: off}
	cbs := [1]unsafe.Pointer{unsafe.Pointer(&cb)}
	if _, _, errno := unix.Syscall(unix.SYS_IO_SUBMIT, ctx, 1, uintptr(unsafe.Pointer(&cbs))); errno != 0 {
		return 0, errno
	}

	// struct io_event.
	var event struct {
		data, obj uint64
		res, res2 int64
	}

	for {
		_, _, errno := unix.Syscall6(unix.SYS_IO_GETEVENTS, ctx, 1, 1, uintptr(unsafe.Pointer(&event)), 0, 0)
		if errno == 0 {
			break
		}

		if errno != unix.EINTR {
			return 0, errno
		}
	}

	if event.res < 0 {
		return 0, unix.Errno(-event.res)
	}

	return int(event.res), nil
}

// uringRead is preadv(2) through an io_uring of one entry.
func uringRead(t *testing.T, fd int, buf []byte, off int64) (int, error) {
	t.Helper()

	// struct io_uring_params.
	var params struct {
		sqEntries, cqEntries, flags, sqThreadCPU, sqThreadIdle, features, wqFd uint32
		reserved                                                               [3]uint32
		sq                                                                     struct {
			head, tail, ringMask, ringEntries, flags, dropped, array, reserved uint32
			userAddr                                                           uint64
		}
		cq struct {
			head, tail, ringMask, ringEntries, overflow, cqes, flags, reserved uint32
			userAddr                                                           uint64
		}
	}

	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if errno == unix.ENOSYS || errno == unix.EPERM {
		env.Skipf(t, "io_uring is not available: %v", errno)
	}

	if errno != 0 {
		return 0, errno
	}

	defer func() { _ = unix.Close(int(ring)) }()

	// The submission ring, the completion ring and the submission entries,
	// at IORING_OFF_SQ_RING, IORING_OFF_CQ_RING and IORING_OFF_SQES.
	var maps [3][]byte

	for i, m := range []struct {
		offset int64
		length uint32
	}{
		{0, params.sq.array + params.sqEntries*4},
		{0x8000000, params.cq.cqes + params.cqEntries*16},
		{0x10000000, params.sqEntries * 64},
	} {
		data, err := unix.Mmap(int(ring), m.offset, int(m.length), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			return 0, err
		}

		defer func() { _ = unix.Munmap(data) }()

		maps[i] = data
	}

	sq, cq, sqe := maps[0], maps[1], maps[2]

	// The kernel reads the iovec during io_uring_enter(2), by an address the
	// Go runtime does not see: keep it out of memory the runtime may move.
	iovec := alignedBuffer(t, 16)
	binary.LittleEndian.PutUint64(iovec, uint64(uintptr(unsafe.Pointer(&buf[0]))))
	binary.LittleEndian.PutUint64(iovec[8:], uint64(len(buf)))

	// struct io_uring_sqe: opcode IORING_OP_READV, fd, off, addr, len.
	sqe[0] = 1
	binary.LittleEndian.PutUint32(sqe[4:], uint32(fd))
	binary.LittleEndian.PutUint64(sqe[8:], uint64(off))
	binary.LittleEndian.PutUint64(sqe[16:], uint64(uintptr(unsafe.Pointer(&iovec[0]))))
	binary.LittleEndian.PutUint32(sqe[24:], 1)

	binary.LittleEndian.PutUint32(sq[params.sq.array:], 0)
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&sq[params.sq.tail])), 1)

	// Submit the entry and wait for its completion (IORING_ENTER_GETEVENTS).
	// An interrupted wait returns with the entry submitted.
	cqTail := (*uint32)(unsafe.Pointer(&cq[params.cq.tail]))
	for submit := uintptr(1); atomic.LoadUint32(cqTail) == 0; {
		submitted, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, submit, 1, 1, 0, 0)
		if errno == 0 {
			submit -= submitted
		} else if errno != unix.EINTR {
			return 0, errno
		}
	}

	// struct io_uring_cqe: user_data, res, flags.
	res := int32(binary.LittleEndian.Uint32(cq[params.cq.cqes+8:]))
	if res < 0 {
		return 0, unix.Errno(-res)
	}

	return int(res), nil
}

func alignedBuffer(t *testing.T, size int) []byte {
	t.Helper()
	buf, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	t.Cleanup(func() { _ = unix.Munmap(buf) })

	return buf
}
