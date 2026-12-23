package cache

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

// cacheDataFds counts the descriptors through which the process pid holds
// cache data files, and how many of them carry O_DIRECT.
func cacheDataFds(t *testing.T, pid int) (held, direct int) {
	t.Helper()

	dir := filepath.Join("/proc", fmt.Sprint(pid), "fd")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}

	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(dir, entry.Name()))
		if err != nil || !strings.HasSuffix(target, mount.CacheDataSuffix) {
			continue
		}

		held++

		info, err := os.ReadFile(filepath.Join("/proc", fmt.Sprint(pid), "fdinfo", entry.Name()))
		if err != nil {
			t.Fatalf("read fdinfo of %s: %v", entry.Name(), err)
		}

		for _, line := range strings.Split(string(info), "\n") {
			if strings.HasPrefix(line, "flags:") {
				var flags int
				if _, err := fmt.Sscanf(line, "flags: %o", &flags); err == nil && flags&unix.O_DIRECT != 0 {
					direct++
				}
			}
		}
	}

	return held, direct
}

// diskBacked reports whether dir is on a filesystem with a page cache of
// its own. tmpfs accepts O_DIRECT but ignores it, and its files are memory
// anyway, so what the test measures would mean nothing there.
func diskBacked(dir string) bool {
	var st unix.Statfs_t

	return unix.Statfs(dir, &st) == nil && st.Type != unix.TMPFS_MAGIC
}

// directIOImage builds a small chunked image of a few files from a tree of
// its own, so the test does not depend on a shared corpus.
func directIOImage(t *testing.T) fixture.Image {
	t.Helper()

	dir := env.WorkDir(t)
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatalf("create %s: %v", src, err)
	}

	data := make([]byte, 3*64*1024+1000)
	for i := range data {
		data[i] = byte(i * 7)
	}

	for name, content := range map[string][]byte{
		"first.bin":  data,
		"second.bin": data[:4096],
		"sub/third":  []byte("a small file\n"),
	} {
		if err := os.WriteFile(filepath.Join(src, name), content, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	for _, layout := range fixture.Layouts {
		if layout.Name == "zstd-4k" {
			return fixture.BuildImage(t, filepath.Join(dir, "image"), src, layout)
		}
	}

	t.Fatal("layout zstd-4k not found")

	return fixture.Image{}
}

// TestCacheDirectIO checks storage.cache_direct_io: on, reading an image
// leaves no cache data in the page cache, off it does. It is skipped unless
// the cache directory's filesystem supports O_DIRECT.
func TestCacheDirectIO(t *testing.T) {
	for _, a := range []mount.Adapter{mount.FUSE{}, mount.Fileio{}} {
		for _, direct := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/%v", a.Name(), direct), func(t *testing.T) {
				cache := newCache(t)
				if err := os.MkdirAll(cache.path, 0o755); err != nil {
					t.Fatalf("create %s: %v", cache.path, err)
				}

				if !diskBacked(cache.path) {
					env.Skipf(t, "%s is not on a disk-backed filesystem", cache.path)
				}

				// A Warm mount first serves the image once to fill the cache
				// and then mounts it again: what is read below comes from the
				// cache file, through the daemon, rather than straight from a
				// fetch.
				m := mount.Mount(t, a, directIOImage(t), mount.Options{
					Mode:     mount.Warm,
					CacheDir: cache.path,
					Config: func(c *mount.Config) {
						c.Storage.CacheDirectIO = mount.Ptr(direct)
					},
				})

				defer m.Unmount()

				mount.ReadAll(t, m.Root)

				// The data file is the daemon's only handle on the cache
				// file, so it is the one to carry O_DIRECT.
				held, directFds := cacheDataFds(t, m.Daemon.Pid())
				if !assert.NotZero(t, held, "the daemon holds the cache data file") {
					t.FailNow()
				}

				if direct {
					assert.Equal(t, held, directFds, "every cache data descriptor has O_DIRECT")
					assert.Zero(t, mount.CacheResident(m.CacheDir), "cache data resident in the page cache")
				} else {
					assert.Zero(t, directFds, "no cache data descriptor has O_DIRECT")
					assert.NotZero(t, mount.CacheResident(m.CacheDir), "cache data resident in the page cache")
				}
			})
		}
	}
}
