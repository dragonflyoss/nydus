package mount

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		var dev string
		for range 20 {
			if out, err := env.Command(t, losetup, "--find", "--show", "--read-only", path).Output(); err == nil {
				dev = strings.TrimSpace(string(out))
				break
			}

			time.Sleep(100 * time.Millisecond)
		}

		if dev == "" {
			dev = strings.TrimSpace(env.Run(t, losetup, "--find", "--show", "--read-only", path))
		}

		t.Cleanup(func() {
			assert.NoError(t, exec.Command(losetup, "--detach", dev).Run())
		})

		return dev
	}

	primary := attach(bootstrap)
	extraDevs := make([]string, 0, len(devices))
	for _, path := range devices {
		extraDevs = append(extraDevs, attach(path))
	}

	if err := mountEROFS(primary, mnt, extraDevs, flags); err != nil {
		return primary, err
	}

	t.Cleanup(func() { Unmount(mnt) })

	return primary, nil
}

// mountEROFS mounts primary and extraDevs as a read-only EROFS filesystem at
// target. It prefers the fsopen/fsconfig/fsmount/move_mount API so each
// `device=` option is passed in its own syscall (lifting mount(2)'s 4095-byte
// options-page limit for deep layer stacks), falling back to unix.Mount if the
// kernel lacks fsopen or an unmapped mount flag is requested.
func mountEROFS(primary, target string, extraDevs []string, flags uintptr) error {
	if mountAttrs, ok := erofsMountAttrs(flags); ok {
		err := mountEROFSNewAPI(primary, target, extraDevs, mountAttrs)
		if !errors.Is(err, unix.ENOSYS) {
			return err
		}
	}

	opts := make([]string, 0, len(extraDevs))
	for _, dev := range extraDevs {
		opts = append(opts, "device="+dev)
	}

	return unix.Mount(primary, target, "erofs", unix.MS_RDONLY|flags, strings.Join(opts, ","))
}

var erofsMountFlagMap = []struct {
	ms   uintptr
	attr int
}{
	{unix.MS_NOSUID, unix.MOUNT_ATTR_NOSUID},
	{unix.MS_NODEV, unix.MOUNT_ATTR_NODEV},
	{unix.MS_NOEXEC, unix.MOUNT_ATTR_NOEXEC},
	{unix.MS_NOATIME, unix.MOUNT_ATTR_NOATIME},
	{unix.MS_NODIRATIME, unix.MOUNT_ATTR_NODIRATIME},
	{unix.MS_RELATIME, unix.MOUNT_ATTR_RELATIME},
	{unix.MS_STRICTATIME, unix.MOUNT_ATTR_STRICTATIME},
}

func erofsMountAttrs(flags uintptr) (int, bool) {
	attrs := unix.MOUNT_ATTR_RDONLY
	rem := flags &^ uintptr(unix.MS_RDONLY)
	for _, m := range erofsMountFlagMap {
		if rem&m.ms != 0 {
			attrs |= m.attr
			rem &^= m.ms
		}
	}

	return attrs, rem == 0
}

func mountEROFSNewAPI(primary, target string, extraDevs []string, mountAttrs int) error {
	fsFD, err := unix.Fsopen("erofs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fsFD) }()

	if err := unix.FsconfigSetFlag(fsFD, "ro"); err != nil {
		return err
	}
	if err := unix.FsconfigSetString(fsFD, "source", primary); err != nil {
		return err
	}
	for _, dev := range extraDevs {
		if err := unix.FsconfigSetString(fsFD, "device", dev); err != nil {
			return err
		}
	}
	if err := unix.FsconfigCreate(fsFD); err != nil {
		return err
	}

	mntFD, err := unix.Fsmount(fsFD, unix.FSMOUNT_CLOEXEC, mountAttrs)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(mntFD) }()

	return unix.MoveMount(mntFD, "", unix.AT_FDCWD, target, unix.MOVE_MOUNT_F_EMPTY_PATH)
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
