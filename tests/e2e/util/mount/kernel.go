package mount

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/erofs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
)

// Kernel mounts a native image with the kernel EROFS driver alone, over
// read-only loop devices of the bootstrap and its blobs: no nydus process
// serves the mount, so what it reads is what the builder wrote.
type Kernel struct{}

// Name returns "kernel".
func (Kernel) Name() string { return "kernel" }

// Require checks what MustHaveEROFS does of any layout.
func (Kernel) Require(t testing.TB) {
	t.Helper()
	MustHaveEROFS(t, fixture.Layout{})
}

// Supports reports Cold alone: there is no cache to warm, and a blob alone
// is not a mountable image.
func (Kernel) Supports(m Mode) bool { return m == Cold }

// Traits reports that no daemon serves the mount.
func (Kernel) Traits() Traits { return Traits{Daemonless: true} }

// Start mounts the image and returns no daemon.
func (Kernel) Start(t testing.TB, req Request) (string, *Daemon, func()) {
	t.Helper()
	MustHaveEROFS(t, req.Image.Layout)

	mnt := filepath.Join(req.Dir, "mnt")
	EROFS(t, mnt, req.Image.Bootstrap, DeviceFiles(t, req.Image.Bootstrap, req.Image.BlobDir, ""))

	return mnt, nil, func() { Unmount(mnt) }
}

// MustHaveEROFS skips t unless the kernel mounts EROFS images of layout over
// loop devices.
func MustHaveEROFS(t testing.TB, layout fixture.Layout) {
	t.Helper()
	env.MustHaveRoot(t)

	// A vendor kernel may carry both features under an older version.
	backported := env.Bool(t, "NYDUS_E2E_EROFS_BACKPORTED", false)
	if !backported {
		env.MustHaveKernel(t, 5, 16, "EROFS chunk-based files on extra devices")
	}

	switch layout.Compressor() {
	case "erofs-lz4":
		if !backported {
			env.MustHaveKernel(t, 6, 1, "EROFS LZ4 fragments")
		}

	case "erofs-zstd":
		env.MustHaveKernel(t, 6, 10, "EROFS zstd")
	}

	env.MustHaveFilesystem(t, "erofs")
	env.LookPath(t, "losetup")

	if os.Getpagesize() != erofs.BlockSize {
		env.Skipf(t, "EROFS images use 4KiB blocks, the page size is %d", os.Getpagesize())
	}
}

// EROFS mounts bootstrap at mnt as TryEROFS does, failing t when the kernel
// refuses it.
func EROFS(t testing.TB, mnt, bootstrap string, devices []string) {
	t.Helper()
	if !assert.NoError(t, TryEROFS(t, mnt, bootstrap, devices)) {
		t.FailNow()
	}
}

// EROFSWithFlags mounts bootstrap at mnt with extra mount flags on top of
// MS_RDONLY, failing t when the kernel refuses it, and returns the primary
// loop device path.
func EROFSWithFlags(t testing.TB, mnt, bootstrap string, devices []string, flags uintptr) string {
	t.Helper()
	primary, err := TryEROFSWithFlags(t, mnt, bootstrap, devices, flags)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	return primary
}

// TryEROFS mounts bootstrap at mnt with the kernel EROFS driver, over
// read-only loop devices of the bootstrap and of devices, its extra devices
// in device table order, and returns the error of a mount the kernel refuses.
// The mount and the loop devices are released when t ends. The caller has
// checked MustHaveEROFS.
func TryEROFS(t testing.TB, mnt, bootstrap string, devices []string) error {
	t.Helper()
	_, err := TryEROFSWithFlags(t, mnt, bootstrap, devices, 0)

	return err
}

// TryEROFSWithFlags mounts bootstrap at mnt as TryEROFS does, applying extra
// mount flags in addition to MS_RDONLY, and returns the primary loop device
// path along with any mount error.
func TryEROFSWithFlags(t testing.TB, mnt, bootstrap string, devices []string, flags uintptr) (string, error) {
	t.Helper()
	losetup := env.LookPath(t, "losetup")

	if !assert.NoError(t, os.MkdirAll(mnt, 0o755)) {
		t.FailNow()
	}

	attach := func(path string) string {
		dev := strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", path))

		t.Cleanup(func() {
			assert.NoError(t, exec.Command(losetup, "--detach", dev).Run())
		})

		return dev
	}

	primary := attach(bootstrap)
	var opts []string

	for _, path := range devices {
		opts = append(opts, "device="+attach(path))
	}

	if err := unix.Mount(primary, mnt, "erofs", unix.MS_RDONLY|flags, strings.Join(opts, ",")); err != nil {
		return primary, err
	}

	t.Cleanup(func() { Unmount(mnt) })

	return primary, nil
}

// DeviceFiles returns the files in dir backing the extra devices of
// bootstrap, in device table order: each is named by its device tag plus
// suffix.
func DeviceFiles(t testing.TB, bootstrap, dir, suffix string) []string {
	t.Helper()
	tags, err := erofs.DeviceTags(bootstrap)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	files := make([]string, len(tags))

	for i, tag := range tags {
		files[i] = filepath.Join(dir, tag+suffix)
		assert.FileExists(t, files[i])
	}

	return files
}
