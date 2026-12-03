package conformance

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func testZeroCopy(t *testing.T, m *mounted) {
	rel := "files/ten_blocks"

	t.Run("Sendfile", func(t *testing.T) {
		t.Parallel()
		want := m.wantBytes(t, rel)
		src := openRO(t, m.Path(rel))
		dst, err := os.Create(filepath.Join(t.TempDir(), "sendfile"))
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = dst.Close() }()
		offset := int64(4095)
		var sent int

		for {
			n, err := unix.Sendfile(int(dst.Fd()), src, &offset, 1<<20)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if n == 0 {
				break
			}

			sent += n
		}

		if !assert.Equal(t, len(want)-4095, sent) {
			t.FailNow()
		}
		if !assert.EqualValues(t, len(want), offset) {
			t.FailNow()
		}

		got, err := os.ReadFile(dst.Name())
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(want[4095:], got))
	})

	t.Run("Splice", func(t *testing.T) {
		t.Parallel()
		want := m.wantBytes(t, rel)
		src := openRO(t, m.Path(rel))
		var p [2]int
		if !assert.NoError(t, unix.Pipe2(p[:], unix.O_CLOEXEC)) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) }()
		offset := int64(1)
		var got []byte
		buf := make([]byte, 64<<10)

		for offset < int64(len(want)) {
			n, err := unix.Splice(src, &offset, p[1], nil, 4097, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.Positive(t, int(n)) {
				t.FailNow()
			}

			for read := 0; read < int(n); {
				nr, err := unix.Read(p[0], buf[:int(n)-read])
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				got = append(got, buf[:nr]...)
				read += nr
			}
		}

		assert.True(t, bytes.Equal(want[1:], got))
	})

	t.Run("CopyFileRange", func(t *testing.T) {
		t.Parallel()
		want := m.wantBytes(t, rel)
		src := openRO(t, m.Path(rel))
		dstPath := filepath.Join(t.TempDir(), "copy")
		dst, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(dst) }()

		n, err := unix.CopyFileRange(src, nil, dst, nil, len(want), 0)
		if errors.Is(err, unix.EXDEV) {
			t.Logf("copy_file_range across filesystems: %v", err)
			return
		}

		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.Equal(t, len(want), n) {
			t.FailNow()
		}

		got, err := os.ReadFile(dstPath)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.True(t, bytes.Equal(want, got))
	})

	t.Run("OpenFlags", func(t *testing.T) {
		t.Parallel()
		if !assert.ErrorIs(t, openErr(m.Path("files/tiny_2b"), unix.O_RDONLY|unix.O_DIRECTORY, 0), unix.ENOTDIR) {
			t.FailNow()
		}
		if !assert.NoError(t, openErr(m.Path("dirs"), unix.O_RDONLY|unix.O_DIRECTORY, 0)) {
			t.FailNow()
		}
		if !assert.ErrorIs(t, openErr(m.Path("dirs"), unix.O_WRONLY, 0), unix.EISDIR) {
			t.FailNow()
		}

		fd, err := unix.Open(m.Path("special/fifo"), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Fstat(fd, &st)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Close(fd)) {
			t.FailNow()
		}
		if !assert.EqualValues(t, unix.S_IFIFO, st.Mode&unix.S_IFMT) {
			t.FailNow()
		}

		fd, err = unix.Open(m.Path("symlinks/link_to_file"), unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Fstat(fd, &st)) {
			t.FailNow()
		}
		if !assert.NoError(t, unix.Close(fd)) {
			t.FailNow()
		}

		assert.EqualValues(t, unix.S_IFLNK, st.Mode&unix.S_IFMT)
	})

	t.Run("OpenatRelative", func(t *testing.T) {
		t.Parallel()
		dirFd := openDir(t, m.Path("files"))
		fd, err := unix.Openat(dirFd, "tiny_2b", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(fd) }()
		buf := make([]byte, 16)
		n, err := unix.Read(fd, buf)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		assert.Equal(t, "hi", string(buf[:n]))

		var stx unix.Statx_t
		if !assert.NoError(t, unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &stx)) {
			t.FailNow()
		}

		assert.EqualValues(t, 2, stx.Size)
	})

	t.Run("DirtyPipe", func(t *testing.T) {
		t.Parallel()
		want := m.wantBytes(t, rel)
		path := m.Path(rel)

		var pipeFDs [2]int
		if !assert.NoError(t, unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC)) {
			t.FailNow()
		}

		defer func() {
			_ = unix.Close(pipeFDs[0])
			_ = unix.Close(pipeFDs[1])
		}()

		pipeSize, err := unix.FcntlInt(uintptr(pipeFDs[1]), unix.F_GETPIPE_SZ, 0)
		if !assert.NoError(t, err) || pipeSize <= 0 {
			pipeSize = 65536
		}

		fill := make([]byte, 4096)
		for written := 0; written < pipeSize; {
			n, werr := unix.Write(pipeFDs[1], fill[:min(len(fill), pipeSize-written)])
			if !assert.NoError(t, werr) {
				t.FailNow()
			}

			written += n
		}

		for drained := 0; drained < pipeSize; {
			n, rerr := unix.Read(pipeFDs[0], fill[:min(len(fill), pipeSize-drained)])
			if !assert.NoError(t, rerr) {
				t.FailNow()
			}

			drained += n
		}

		roFD := openRO(t, path)
		off := int64(0)
		n, err := unix.Splice(roFD, &off, pipeFDs[1], nil, 1, 0)
		if !assert.NoError(t, err) || !assert.EqualValues(t, 1, n) {
			t.FailNow()
		}

		_, err = unix.Write(pipeFDs[1], []byte("DIRTYPIPE_CORRUPTION"))
		assert.NoError(t, err)

		gotWarm, err := os.ReadFile(path)
		assert.NoError(t, err)
		assert.True(t, bytes.Equal(want, gotWarm))

		assert.NoError(t, unix.Fadvise(roFD, 0, 0, unix.FADV_DONTNEED))
		gotCold := make([]byte, len(want))
		rn, rerr := unix.Pread(roFD, gotCold, 0)
		assert.NoError(t, rerr)
		assert.True(t, bytes.Equal(want, gotCold[:rn]))
	})

	t.Run("CopyFileRangeEdges", func(t *testing.T) {
		t.Parallel()
		smallRel := "files/small_100b"
		want := m.wantBytes(t, smallRel)
		srcFD := openRO(t, m.Path(smallRel))

		roDst := openRO(t, m.Path(rel))
		srcOff, dstOff := int64(0), int64(0)
		_, cerr := unix.CopyFileRange(srcFD, &srcOff, roDst, &dstOff, 10, 0)
		assert.ErrorIs(t, cerr, unix.EBADF)

		dstPath := filepath.Join(t.TempDir(), "dst")
		dstFD, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(dstFD) }()

		_, cerr = unix.CopyFileRange(srcFD, &srcOff, dstFD, &dstOff, 10, 1)
		assert.ErrorIs(t, cerr, unix.EINVAL)

		ro, wo := int64(0), int64(0)
		n, cerr := unix.CopyFileRange(srcFD, &ro, dstFD, &wo, 1, 0)
		if errors.Is(cerr, unix.EXDEV) {
			return
		}
		if assert.NoError(t, cerr) {
			assert.Equal(t, 1, n)
		}

		for _, off := range []int64{1, 50, int64(len(want) - 1)} {
			ro, wo = off, off
			n, cerr = unix.CopyFileRange(srcFD, &ro, dstFD, &wo, 1, 0)
			if assert.NoError(t, cerr) {
				assert.Equal(t, 1, n)
			}
		}

		eofOff, endDst := int64(len(want)+10), int64(0)
		n, cerr = unix.CopyFileRange(srcFD, &eofOff, dstFD, &endDst, 16, 0)
		assert.NoError(t, cerr)
		assert.Zero(t, n)
	})
}
