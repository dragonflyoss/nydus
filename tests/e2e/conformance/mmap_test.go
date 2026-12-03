package conformance

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
)

func testMmap(t *testing.T, m *mounted) {
	t.Run("SharedReadMatchesFile", func(t *testing.T) {
		t.Parallel()
		for _, rel := range []string{"files/ten_blocks", "files/sparse_hole", "files/large_256k"} {
			want := m.wantBytes(t, rel)
			data := mapFile(t, m.Path(rel), len(want), unix.PROT_READ, unix.MAP_SHARED)
			fstest.ReadMapped(t, func() { assert.True(t, bytes.Equal(want, data)) })
		}
	})

	t.Run("OffsetMapping", func(t *testing.T) {
		t.Parallel()
		rel := "files/large_256k"
		want := m.wantBytes(t, rel)
		page := os.Getpagesize()
		size := len(want) / page * page
		if !assert.Greater(t, size, page) {
			t.FailNow()
		}

		fd := openRO(t, m.Path(rel))
		data, err := unix.Mmap(fd, int64(page), size-page, unix.PROT_READ, unix.MAP_SHARED)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Munmap(data) }()

		fstest.ReadMapped(t, func() {
			for i := len(data) - page; i >= 0; i -= page {
				assert.True(t, bytes.Equal(want[page+i:page+i+page], data[i:i+page]))
			}
		})
	})

	t.Run("TailPageIsZeroPadded", func(t *testing.T) {
		t.Parallel()
		rel := "files/one_over_block"
		want := m.wantBytes(t, rel)
		page := os.Getpagesize()
		mapped := (len(want) + page - 1) / page * page
		data := mapFile(t, m.Path(rel), mapped, unix.PROT_READ, unix.MAP_PRIVATE)
		fstest.ReadMapped(t, func() {
			if !assert.True(t, bytes.Equal(want, data[:len(want)])) {
				t.FailNow()
			}

			assert.True(t, bytes.Equal(make([]byte, mapped-len(want)), data[len(want):]))
		})
	})

	t.Run("PrivateWriteIsCopyOnWrite", func(t *testing.T) {
		t.Parallel()
		rel := "files/exact_block"
		want := m.wantBytes(t, rel)
		fd := openRO(t, m.Path(rel))
		data, err := unix.Mmap(fd, 0, len(want), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		fstest.ReadMapped(t, func() {
			data[0] ^= 0xff
			if !assert.NotEqual(t, want[0], data[0]) {
				t.FailNow()
			}
		})
		if !assert.NoError(t, unix.Munmap(data)) {
			t.FailNow()
		}

		after, err := os.ReadFile(m.Path(rel))
		if !assert.NoError(t, err) {
			t.FailNow()
		}
		if !assert.True(t, bytes.Equal(want, after)) {
			t.FailNow()
		}

		again := mapFile(t, m.Path(rel), len(want), unix.PROT_READ, unix.MAP_SHARED)
		fstest.ReadMapped(t, func() { assert.True(t, bytes.Equal(want, again)) })
	})

	t.Run("SharedWriteMappingRejected", func(t *testing.T) {
		t.Parallel()
		fd := openRO(t, m.Path("files/exact_block"))
		_, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		assert.ErrorIs(t, err, unix.EACCES)
	})

	t.Run("PastEOFTriggersSIGBUS", func(t *testing.T) {
		t.Parallel()
		rel := "files/small_100b"
		want := m.wantBytes(t, rel)
		page := os.Getpagesize()
		data := mapFile(t, m.Path(rel), 2*page, unix.PROT_READ, unix.MAP_SHARED)

		assert.True(t, bytes.Equal(want, data[:len(want)]))
		assert.True(t, bytes.Equal(make([]byte, page-len(want)), data[len(want):page]))

		busFaulted := false
		func() {
			defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
			defer func() {
				if recover() != nil {
					busFaulted = true
				}
			}()

			_ = readByteNoInline(data, page)
		}()

		assert.True(t, busFaulted)
	})

	t.Run("ConcurrentPrivateCoW", func(t *testing.T) {
		t.Parallel()
		rel := "files/large_256k"
		want := m.wantBytes(t, rel)
		fd := openRO(t, m.Path(rel))
		page := os.Getpagesize()

		var wg sync.WaitGroup
		for id := range 8 {
			wg.Go(func() {
				buf, err := unix.Mmap(fd, 0, len(want), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
				if !assert.NoError(t, err) {
					return
				}

				defer func() { _ = unix.Munmap(buf) }()
				assert.True(t, bytes.Equal(want, buf))

				for off := 0; off < len(buf); off += page {
					buf[off] ^= byte(id + 1)
				}
			})
		}

		wg.Wait()

		got, err := os.ReadFile(m.Path(rel))
		assert.NoError(t, err)
		assert.True(t, bytes.Equal(want, got))
	})

	t.Run("MmapToDirectIO", func(t *testing.T) {
		t.Parallel()
		rel := "files/ten_blocks"
		want := m.wantBytes(t, rel)
		mapped := mapFile(t, m.Path(rel), len(want), unix.PROT_READ, unix.MAP_SHARED)

		dstPath := filepath.Join(env.WorkDir(t), "dio_dst")
		dstFD, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_DIRECT|unix.O_CLOEXEC, 0o644)
		if errors.Is(err, unix.EINVAL) {
			env.Skipf(t, "work dir filesystem does not support O_DIRECT")
		}
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		defer func() { _ = unix.Close(dstFD) }()

		n, err := unix.Pwrite(dstFD, mapped[:directReadSize], 0)
		if assert.NoError(t, err) && assert.Equal(t, directReadSize, n) {
			got, rerr := os.ReadFile(dstPath)
			assert.NoError(t, rerr)
			assert.True(t, bytes.Equal(want[:directReadSize], got))
		}
	})
}

//go:noinline
func readByteNoInline(b []byte, idx int) byte {
	return b[idx]
}
