package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// TestOverlayUpperReuse keeps the upper directory of an overlay over a kernel
// EROFS mount and mounts it over another image, as the writable layer of a
// container that outlives its image. overlayfs stores in a copied-up file the
// file handle of the lower file it came from, and resolves it in a lower
// filesystem of the same uuid; an EROFS file handle is a nid. Under one uuid
// for both images the handle resolves to whatever the nid names in the second
// one, and that file then reads as the copied-up one.
func TestOverlayUpperReuse(t *testing.T) {
	t.Parallel()
	layout := fixture.MustLayout(t, "erofs-lz4")
	mount.MustHaveEROFS(t, layout)
	env.MustHaveFilesystem(t, "overlay")

	// The upper directory cannot be on overlayfs, which the work directory
	// of a test run in a container is.
	dir := env.WorkDir(t)
	rw := filepath.Join(dir, "rw")
	upper, work := filepath.Join(rw, "upper"), filepath.Join(rw, "work")
	if !assert.NoError(t, os.Mkdir(rw, 0o755)) || !assert.NoError(t, unix.Mount("tmpfs", rw, "tmpfs", 0, "")) {
		t.FailNow()
	}

	t.Cleanup(func() { mount.Unmount(rw) })

	if !assert.NoError(t, os.Mkdir(upper, 0o755)) || !assert.NoError(t, os.Mkdir(work, 0o755)) {
		t.FailNow()
	}

	const files = 16
	path := func(root string, i int) string { return filepath.Join(root, fmt.Sprintf("f%02d", i)) }
	content := func(i int) string { return fmt.Sprintf("file %02d of the image\n", i) }
	const written = "written in the upper directory\n"

	// The second image has one more file, ahead of the others: a nid of the
	// first image names an earlier file there.
	build := func(name string, extra bool) fixture.Image {
		src := filepath.Join(dir, name, "source")
		if !assert.NoError(t, os.MkdirAll(src, 0o755)) {
			t.FailNow()
		}

		if extra {
			assert.NoError(t, os.WriteFile(filepath.Join(src, "e"), []byte("only in the second image\n"), 0o644))
		}

		for i := range files {
			assert.NoError(t, os.WriteFile(path(src, i), []byte(content(i)), 0o644))
		}

		return fixture.BuildImage(t, filepath.Join(dir, name), src, layout)
	}
	first, second := build("first", false), build("second", true)

	// index=off, as container runtimes mount it: the index ties an upper
	// directory to one lower filesystem.
	overlay := func(t *testing.T, img fixture.Image) string {
		lower := mountEROFS(t, img.Bootstrap, mount.DeviceFiles(t, img.Bootstrap, img.BlobDir, ""))
		merged := filepath.Join(env.WorkDir(t), "merged")
		if !assert.NoError(t, os.Mkdir(merged, 0o755)) {
			t.FailNow()
		}

		opts := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + ",index=off"
		if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(merged) })

		return merged
	}

	changed := func(i int) bool { return i >= files/2 }

	if !t.Run("Write", func(t *testing.T) {
		merged := overlay(t, first)

		for i := files / 2; i < files; i++ {
			f, err := os.OpenFile(path(merged, i), os.O_WRONLY|os.O_APPEND, 0)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			_, err = f.WriteString(written)
			assert.NoError(t, err)
			assert.NoError(t, f.Close())
		}
	}) {
		t.FailNow()
	}

	// Each order leaves the other file of a pair in the inode cache first.
	for name, changedFirst := range map[string]bool{"ChangedFirst": true, "UnchangedFirst": false} {
		t.Run(name, func(t *testing.T) {
			merged := overlay(t, second)

			for _, wantChanged := range []bool{changedFirst, !changedFirst} {
				for i := range files {
					if changed(i) != wantChanged {
						continue
					}

					want := content(i)
					if wantChanged {
						want += written
					}

					got, err := os.ReadFile(path(merged, i))
					if assert.NoError(t, err) {
						assert.Equal(t, want, string(got), path(merged, i))
					}
				}
			}
		})
	}
}
