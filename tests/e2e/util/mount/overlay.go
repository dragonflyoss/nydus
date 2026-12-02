package mount

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
)

// Overlay mounts an overlayfs whose sole lower layer is lower, backed by a
// tmpfs upper and work directory with the options a container runtime uses,
// and returns the merged root. Both mounts are torn down when t ends.
func Overlay(t testing.TB, lower string) string {
	t.Helper()
	env.MustHaveRoot(t)
	env.MustHaveFilesystem(t, "overlay")

	// The upper directory cannot reside on overlayfs, which a test work
	// directory inside a container often does, so back it with tmpfs.
	dir := env.WorkDir(t)
	rw := filepath.Join(dir, "rw")
	merged := filepath.Join(dir, "merged")
	if !assert.NoError(t, os.Mkdir(rw, 0o755)) || !assert.NoError(t, os.Mkdir(merged, 0o755)) {
		t.FailNow()
	}
	if !assert.NoError(t, unix.Mount("tmpfs", rw, "tmpfs", 0, "")) {
		t.FailNow()
	}

	// Registered before the overlay so it runs after merged is unmounted.
	t.Cleanup(func() { Unmount(rw) })

	upper := filepath.Join(rw, "upper")
	work := filepath.Join(rw, "work")
	if !assert.NoError(t, os.Mkdir(upper, 0o755)) || !assert.NoError(t, os.Mkdir(work, 0o755)) {
		t.FailNow()
	}

	opts := strings.Join([]string{
		"lowerdir=" + lower,
		"upperdir=" + upper,
		"workdir=" + work,
		"index=off",
	}, ",")
	if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
		t.FailNow()
	}

	t.Cleanup(func() { Unmount(merged) })

	return merged
}
