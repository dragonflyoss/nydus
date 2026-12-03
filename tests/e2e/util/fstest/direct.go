package fstest

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// ErrIOUringUnavailable reports that the running kernel or sandbox refuses
// io_uring_setup(2) with ENOSYS or EPERM.
var ErrIOUringUnavailable = errors.New("io_uring is not available")

// RWFNowait is the Linux RWF_NOWAIT per-I/O flag from include/uapi/linux/fs.h.
const RWFNowait = 0x00000008

// Linux native AIO and io_uring UAPI constants from
// include/uapi/linux/aio_abi.h and include/uapi/linux/io_uring.h.
const (
	iocbCmdPread  = 0
	iocbCmdPwrite = 1

	ioUringOffSQRing       = 0
	ioUringOffCQRing       = 0x8000000
	ioUringOffSQEs         = 0x10000000
	ioUringOpReadv         = 1
	ioUringEnterGetEvents  = 1
	ioUringSQEntryIndexLen = 4
	ioUringSQESize         = 64
	ioUringCQESize         = 16
)

// iocb mirrors struct iocb from include/uapi/linux/aio_abi.h on little-endian
// Linux.
type iocb struct {
	data     uint64
	key      uint32
	rwFlags  uint32
	opcode   uint16
	prio     int16
	fd       uint32
	buf      uint64
	nbytes   uint64
	offset   int64
	reserved uint64
	flags    uint32
	resfd    uint32
}

// ioEvent mirrors struct io_event from include/uapi/linux/aio_abi.h.
type ioEvent struct {
	data uint64
	obj  uint64
	res  int64
	res2 int64
}

// ioSQRingOffsets mirrors struct io_sqring_offsets from
// include/uapi/linux/io_uring.h.
type ioSQRingOffsets struct {
	head        uint32
	tail        uint32
	ringMask    uint32
	ringEntries uint32
	flags       uint32
	dropped     uint32
	array       uint32
	resv1       uint32
	userAddr    uint64
}

// ioCQRingOffsets mirrors struct io_cqring_offsets from
// include/uapi/linux/io_uring.h.
type ioCQRingOffsets struct {
	head        uint32
	tail        uint32
	ringMask    uint32
	ringEntries uint32
	overflow    uint32
	cqes        uint32
	flags       uint32
	resv1       uint32
	userAddr    uint64
}

// ioUringParams mirrors struct io_uring_params from
// include/uapi/linux/io_uring.h.
type ioUringParams struct {
	sqEntries    uint32
	cqEntries    uint32
	flags        uint32
	sqThreadCPU  uint32
	sqThreadIdle uint32
	features     uint32
	wqFD         uint32
	resv         [3]uint32
	sqOff        ioSQRingOffsets
	cqOff        ioCQRingOffsets
}

// ioUringSQE mirrors struct io_uring_sqe from include/uapi/linux/io_uring.h.
type ioUringSQE struct {
	opcode      uint8
	flags       uint8
	ioprio      uint16
	fd          int32
	off         uint64
	addr        uint64
	length      uint32
	opFlags     uint32
	userData    uint64
	bufIndex    uint16
	personality uint16
	spliceFDIn  int32
	pad         [2]uint64
}

// ioUringCQE mirrors struct io_uring_cqe from include/uapi/linux/io_uring.h.
type ioUringCQE struct {
	userData uint64
	res      int32
	flags    uint32
}

// AlignedBuffer allocates a page-aligned anonymous buffer suitable for
// O_DIRECT I/O and releases it when t ends.
func AlignedBuffer(t testing.TB, size int) []byte {
	t.Helper()
	buf, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	t.Cleanup(func() { _ = unix.Munmap(buf) })

	return buf
}

// AIORead issues a single pread(2)-equivalent read on fd at off into buf
// through the Linux native AIO interface.
func AIORead(fd int, buf []byte, off int64) (int, error) {
	return aio(fd, buf, off, iocbCmdPread)
}

// AIOWrite issues a single pwrite(2)-equivalent write of buf to fd at off
// through the Linux native AIO interface.
func AIOWrite(fd int, buf []byte, off int64) (int, error) {
	return aio(fd, buf, off, iocbCmdPwrite)
}

func aio(fd int, buf []byte, off int64, opcode uint16) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}

	var ctx uintptr
	if _, _, errno := unix.Syscall(unix.SYS_IO_SETUP, 1, uintptr(unsafe.Pointer(&ctx)), 0); errno != 0 {
		return 0, errno
	}

	defer func() { _, _, _ = unix.Syscall(unix.SYS_IO_DESTROY, ctx, 0, 0) }()

	cb := iocb{
		opcode: opcode,
		fd:     uint32(fd),
		buf:    uint64(uintptr(unsafe.Pointer(&buf[0]))),
		nbytes: uint64(len(buf)),
		offset: off,
	}
	cbs := [1]unsafe.Pointer{unsafe.Pointer(&cb)}

	if _, _, errno := unix.Syscall(unix.SYS_IO_SUBMIT, ctx, 1, uintptr(unsafe.Pointer(&cbs))); errno != 0 {
		return 0, errno
	}

	var event ioEvent
	for {
		_, _, errno := unix.Syscall6(unix.SYS_IO_GETEVENTS, ctx, 1, 1, uintptr(unsafe.Pointer(&event)), 0, 0)
		if errno == 0 {
			break
		}
		if errno != unix.EINTR {
			return 0, errno
		}
	}

	runtime.KeepAlive(buf)
	runtime.KeepAlive(&cb)
	runtime.KeepAlive(&cbs)

	if event.res < 0 {
		return 0, unix.Errno(-event.res)
	}

	return int(event.res), nil
}

// IOUringRead issues a single preadv(2)-equivalent read on fd at off into buf
// through a one-entry io_uring. When the kernel or sandbox rejects
// io_uring_setup(2) with ENOSYS or EPERM, the returned error wraps
// ErrIOUringUnavailable.
func IOUringRead(fd int, buf []byte, off int64) (int, error) {
	return IOUringReadFlags(fd, buf, off, 0)
}

// IOUringReadFlags issues a single preadv2(2)-equivalent read on fd at off
// into buf with rw_flags set to opFlags (such as RWFNowait) through a
// one-entry io_uring.
func IOUringReadFlags(fd int, buf []byte, off int64, opFlags uint32) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}

	var params ioUringParams
	ring, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0)
	if errno == unix.ENOSYS || errno == unix.EPERM {
		return 0, fmt.Errorf("%w: %v", ErrIOUringUnavailable, errno)
	}
	if errno != 0 {
		return 0, errno
	}

	defer func() { _ = unix.Close(int(ring)) }()

	sq, err := unix.Mmap(int(ring), ioUringOffSQRing, int(params.sqOff.array+params.sqEntries*ioUringSQEntryIndexLen), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}

	defer func() { _ = unix.Munmap(sq) }()

	cq, err := unix.Mmap(int(ring), ioUringOffCQRing, int(params.cqOff.cqes+params.cqEntries*ioUringCQESize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}

	defer func() { _ = unix.Munmap(cq) }()

	sqes, err := unix.Mmap(int(ring), ioUringOffSQEs, int(params.sqEntries*ioUringSQESize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}

	defer func() { _ = unix.Munmap(sqes) }()

	// Keep the iovec outside Go-managed heap/stack memory because the kernel
	// dereferences its address during io_uring_enter(2).
	iovecMem, err := unix.Mmap(-1, 0, int(unsafe.Sizeof(unix.Iovec{})), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return 0, err
	}

	defer func() { _ = unix.Munmap(iovecMem) }()

	iov := (*unix.Iovec)(unsafe.Pointer(&iovecMem[0]))
	iov.Base = &buf[0]
	iov.SetLen(len(buf))

	sqe := (*ioUringSQE)(unsafe.Pointer(&sqes[0]))
	*sqe = ioUringSQE{
		opcode:  ioUringOpReadv,
		fd:      int32(fd),
		off:     uint64(off),
		addr:    uint64(uintptr(unsafe.Pointer(&iovecMem[0]))),
		length:  1,
		opFlags: opFlags,
	}

	*(*uint32)(unsafe.Pointer(&sq[params.sqOff.array])) = 0
	atomic.StoreUint32((*uint32)(unsafe.Pointer(&sq[params.sqOff.tail])), 1)

	// Submit the SQE and wait for its CQE. An interrupted enter may have
	// already consumed the submission, so subtract submitted entries.
	cqTail := (*uint32)(unsafe.Pointer(&cq[params.cqOff.tail]))
	for submit := uintptr(1); atomic.LoadUint32(cqTail) == 0; {
		submitted, _, errno := unix.Syscall6(unix.SYS_IO_URING_ENTER, ring, submit, 1, ioUringEnterGetEvents, 0, 0)
		if errno == 0 {
			submit -= submitted
		} else if errno != unix.EINTR {
			return 0, errno
		}
	}

	runtime.KeepAlive(buf)
	runtime.KeepAlive(iovecMem)

	cqe := (*ioUringCQE)(unsafe.Pointer(&cq[params.cqOff.cqes]))
	if cqe.res < 0 {
		return 0, unix.Errno(-cqe.res)
	}

	return int(cqe.res), nil
}
