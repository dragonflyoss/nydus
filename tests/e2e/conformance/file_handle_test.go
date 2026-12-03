package conformance

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

func testFileHandle(t *testing.T, a mount.Adapter) {
	_, isFUSE := a.(mount.FUSE)
	traits := mount.TraitsOf(a)

	img := semanticImageFor(t, a)
	m := &mounted{Mounted: mount.Mount(t, a, img, mount.Options{}), adapter: a}
	mountFD := openDir(t, m.Root)

	type target struct {
		rel    string
		handle unix.FileHandle
		ino    uint64
	}

	var targets []target

	for _, rel := range []string{"files/small_100b", "dirs/a/b/c", "dirs/a/b/c/d/e/f/deep_file"} {
		handle, _, err := unix.NameToHandleAt(unix.AT_FDCWD, m.Path(rel), 0)
		if !assert.NoError(t, err) {
			t.FailNow()
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Lstat(m.Path(rel), &st)) {
			t.FailNow()
		}

		targets = append(targets, target{rel: rel, handle: handle, ino: st.Ino})
	}

	decodeAll := func(t *testing.T, mfd int, cur *mounted) {
		t.Helper()
		for _, tgt := range targets {
			fd, err := unix.OpenByHandleAt(mfd, tgt.handle, unix.O_RDONLY|unix.O_CLOEXEC)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			f := os.NewFile(uintptr(fd), tgt.rel)

			var st unix.Stat_t
			if !assert.NoError(t, unix.Fstat(fd, &st)) {
				t.FailNow()
			}

			assert.Equal(t, tgt.ino, st.Ino)

			if st.Mode&unix.S_IFMT == unix.S_IFREG {
				got, err := io.ReadAll(f)
				if !assert.NoError(t, err) {
					t.FailNow()
				}

				assert.Equal(t, cur.wantBytes(t, tgt.rel), got)
			}

			_ = f.Close()
		}
	}

	evicted := !isFUSE
	rounds := 5
	if !isFUSE {
		rounds = 2
	}

	for range rounds {
		fstest.DropCaches(t, "2")

		var before float64
		if isFUSE {
			before = m.API.Metrics(t).Sum("nydus_fs_op_total", `operation="lookup"`)
		}

		decodeAll(t, mountFD, m)

		if isFUSE && m.API.Metrics(t).Sum("nydus_fs_op_total", `operation="lookup"`) > before {
			evicted = true
			break
		}
	}

	assert.True(t, evicted)

	if traits.Daemonless {
		m.Unmount()
		remounted := &mounted{Mounted: mount.Mount(t, a, img, mount.Options{}), adapter: a}
		decodeAll(t, openDir(t, remounted.Root), remounted)
	}
}
