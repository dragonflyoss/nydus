package kernel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

const (
	overlayfsSuperMagic = 0x794c7630
	overlayLowerLayout  = "erofs-lz4"
	overlayOfflineOpts  = "index=off,redirect_dir=off,xino=off"
)

type overlayMount struct {
	merged string
	upper  string
	work   string
	lowers []string
	opts   string
}

func (o *overlayMount) remount(t testing.TB) {
	t.Helper()
	mount.Unmount(o.merged)
	if !assert.NoError(t, unix.Mount("overlay", o.merged, "overlay", 0, o.opts)) {
		t.FailNow()
	}
}

func setupOverlayUpper(t testing.TB, kind string) (upper, work string) {
	t.Helper()
	base := filepath.Join(env.WorkDir(t), "rw")
	if !assert.NoError(t, os.MkdirAll(base, 0o755)) {
		t.FailNow()
	}

	switch kind {
	case "tmpfs":
		if !assert.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, "")) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(base) })

	case "tmpfs-small":
		if !assert.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, "size=4M")) {
			t.FailNow()
		}

		t.Cleanup(func() { mount.Unmount(base) })

	default:
		var sfs unix.Statfs_t
		if unix.Statfs(base, &sfs) == nil && sfs.Type == overlayfsSuperMagic {
			if !assert.NoError(t, unix.Mount("tmpfs", base, "tmpfs", 0, "")) {
				t.FailNow()
			}

			t.Cleanup(func() { mount.Unmount(base) })
		}
	}

	upper = filepath.Join(base, "upper")
	work = filepath.Join(base, "work")
	if !assert.NoError(t, os.MkdirAll(upper, 0o755)) || !assert.NoError(t, os.MkdirAll(work, 0o755)) {
		t.FailNow()
	}

	return upper, work
}

func mountOverlayWith(t testing.TB, lowers []string, upperKind, extraOpts string) *overlayMount {
	t.Helper()
	env.MustHaveFilesystem(t, "overlay")
	upper, work := setupOverlayUpper(t, upperKind)
	workDir := env.WorkDir(t)

	for p := workDir; p != "/" && p != "."; p = filepath.Dir(p) {
		if strings.HasPrefix(filepath.Base(p), "Test") || p == workDir {
			_ = os.Chmod(p, 0o755)
		} else {
			break
		}
	}

	merged := filepath.Join(workDir, "merged")
	if !assert.NoError(t, os.MkdirAll(merged, 0o755)) {
		t.FailNow()
	}

	extraOpts = normalizeOverlayOpts(extraOpts)

	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s", strings.Join(lowers, ":"), upper, work)
	if extraOpts != "" {
		opts += "," + extraOpts
	}
	if !assert.NoError(t, unix.Mount("overlay", merged, "overlay", 0, opts)) {
		t.FailNow()
	}

	t.Cleanup(func() { mount.Unmount(merged) })

	return &overlayMount{merged: merged, upper: upper, work: work, lowers: lowers, opts: opts}
}

func normalizeOverlayOpts(extraOpts string) string {
	if extraOpts == "" {
		return ""
	}

	tokens := strings.Split(extraOpts, ",")
	if !slices.Contains(tokens, "index=off") {
		return extraOpts
	}

	for _, tok := range tokens {
		if strings.HasPrefix(tok, "redirect_dir=") || strings.HasPrefix(tok, "xino=") {
			return extraOpts
		}
	}

	// Explicitly disable redirect_dir and xino alongside bare index=off so
	// kernels with CONFIG_OVERLAY_FS_REDIRECT_DIR=y satisfy
	// ovl_allow_offline_changes() and skip lower origin handle decoding.
	return extraOpts + ",redirect_dir=off,xino=off"
}

type overlayLower struct {
	name    string
	adapter mount.Adapter
	// hasUUID reports whether the lower filesystem exposes a persistent non-null
	// superblock UUID (sb->s_uuid); Linux FUSE leaves s_uuid null, so overlayfs
	// rejects multi-lower origin verification (ovl_lower_uuid_ok).
	hasUUID bool
}

var (
	fuseLower = overlayLower{name: "FUSE", adapter: mount.FUSE{}, hasUUID: false}

	overlayLowers = []overlayLower{
		{name: "EROFS", adapter: mount.Kernel{}, hasUUID: true},
		fuseLower,
	}
)

func bigTestPayloads(seed uint32) (compBig, randBig []byte) {
	compBig = make([]byte, 192*1024)
	for i := range compBig {
		compBig[i] = byte('A' + (i/4096)%26)
	}
	randBig = make([]byte, 192*1024)
	for i := range randBig {
		randBig[i] = byte((uint32(i)*2654435761 + seed) >> 11)
	}
	return compBig, randBig
}

func (l overlayLower) require(t testing.TB) {
	t.Helper()
	if mount.TraitsOf(l.adapter).Daemonless {
		mount.MustHaveEROFS(t, fixture.MustLayout(t, overlayLowerLayout))
	} else {
		l.adapter.Require(t)
	}

	env.MustHaveFilesystem(t, "overlay")
}

func (l overlayLower) mount(t testing.TB, img fixture.Image) string {
	t.Helper()

	return mount.Mount(t, l.adapter, img, mount.Options{}).Root
}

func (l overlayLower) build(t testing.TB, name string, populate func(src string)) (fixture.Image, string) {
	t.Helper()

	return l.buildWith(t, name, overlayLowerLayout, populate)
}

func (l overlayLower) buildWith(t testing.TB, name, layoutName string, populate func(src string)) (fixture.Image, string) {
	t.Helper()
	layout := fixture.MustLayout(t, layoutName)
	dir := filepath.Join(env.WorkDir(t), name)
	src := filepath.Join(dir, "src")
	require.NoError(t, os.MkdirAll(src, 0o755))

	populate(src)
	img := fixture.BuildImage(t, dir, src, layout)

	return img, l.mount(t, img)
}

func (l overlayLower) isFUSE() bool {
	_, ok := l.adapter.(mount.FUSE)

	return ok
}

// hasDisconnectedDentryEpochBug reports whether the running kernel hits the
// Linux >= 6.16 fuse_get_dentry() bug where disconnected dentries keep
// d_time=0 < fc->epoch=1, causing subsequent cached ovl_revalidate_real()
// calls after drop_caches to fail with ESTALE.
func (l overlayLower) hasDisconnectedDentryEpochBug() bool {
	return l.isFUSE() && env.KernelAtLeast(6, 16)
}

func (l overlayLower) guardDropCaches(t testing.TB) {
	t.Helper()
	if l.hasDisconnectedDentryEpochBug() {
		fstest.BlockDropCaches(t)
	}
}

func assertDirentInos(t *testing.T, dir string) {
	t.Helper()
	for _, entry := range fstest.ReadDirents(t, dir, 8192) {
		if entry.Name == "." || entry.Name == ".." {
			continue
		}

		var st unix.Stat_t
		if !assert.NoError(t, unix.Lstat(filepath.Join(dir, entry.Name), &st)) {
			t.FailNow()
		}

		assert.Equal(t, st.Ino, entry.Ino)
	}
}

// assertReadOnlyDirectIO verifies O_RDONLY|O_DIRECT reads through o against
// want at offsets (warm and after drop_caches) without copying up into o.upper.
// When allowCompressedEINVAL is true (kernel z_erofs compressed lower), EINVAL
// is accepted only if o.lowers[0] itself returns EINVAL.
func (o *overlayMount) assertReadOnlyDirectIO(
	t *testing.T,
	relPath string,
	want []byte,
	offsets []int,
	allowCompressedEINVAL bool,
) {
	t.Helper()
	buf := fstest.AlignedBuffer(t, 16*1024)
	fd, err := unix.Open(filepath.Join(o.merged, relPath), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
	if allowCompressedEINVAL && errors.Is(err, unix.EINVAL) {
		probeFD, perr := unix.Open(filepath.Join(o.lowers[0], relPath), unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
		if probeFD >= 0 {
			_ = unix.Close(probeFD)
		}
		assert.ErrorIs(t, perr, unix.EINVAL)
		_, stErr := os.Lstat(filepath.Join(o.upper, relPath))
		assert.ErrorIs(t, stErr, os.ErrNotExist, "%s should remain uncopied in lowerdir", relPath)
		return
	}
	require.NoError(t, err)
	defer func() { assert.NoError(t, unix.Close(fd)) }()

	for _, pass := range []string{"warm", "after-drop-caches"} {
		if pass == "after-drop-caches" {
			fstest.DropCaches(t, "3")
		}
		for _, off := range offsets {
			n, rerr := unix.Pread(fd, buf, int64(off))
			require.NoError(t, rerr, "%s (%s) at off %d", relPath, pass, off)
			require.Equal(t, len(buf), n)
			assert.True(t, bytes.Equal(want[off:off+n], buf[:n]), "%s (%s) mismatch at off %d", relPath, pass, off)
		}
	}

	_, stErr := os.Lstat(filepath.Join(o.upper, relPath))
	assert.ErrorIs(t, stErr, os.ErrNotExist, "O_RDONLY|O_DIRECT must not copy up %s", relPath)
}

// copyFileRange copies size bytes from srcPath to dstPath via copy_file_range.
// Returns false if the kernel returns EXDEV on the first cross-sb call.
func copyFileRange(t testing.TB, srcPath, dstPath string, size int) bool {
	t.Helper()
	srcFD, err := unix.Open(srcPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { assert.NoError(t, unix.Close(srcFD)) }()

	dstFD, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
	require.NoError(t, err)
	defer func() { assert.NoError(t, unix.Close(dstFD)) }()

	var roff, woff int64
	for roff < int64(size) {
		n, cerr := unix.CopyFileRange(srcFD, &roff, dstFD, &woff, size-int(roff), 0)
		if roff == 0 && errors.Is(cerr, unix.EXDEV) {
			return false
		}
		require.NoError(t, cerr)
		require.Positive(t, n)
	}

	return true
}

func sendfileRange(t testing.TB, srcPath, dstPath string, off int64, size int) {
	t.Helper()
	srcFD, err := unix.Open(srcPath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer func() { assert.NoError(t, unix.Close(srcFD)) }()

	dstFD, err := unix.Open(dstPath, unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
	require.NoError(t, err)
	defer func() { assert.NoError(t, unix.Close(dstFD)) }()

	for rem := size; rem > 0; {
		n, serr := unix.Sendfile(dstFD, srcFD, &off, rem)
		require.NoError(t, serr)
		require.Positive(t, n)
		rem -= n
	}
}

func TestOverlayUpperReuse(t *testing.T) {
	t.Parallel()
	for _, lower := range overlayLowers {
		t.Run(lower.name, func(t *testing.T) {
			t.Parallel()
			lower.require(t)
			lower.guardDropCaches(t)
			runOverlayUpperReuse(t, lower)
		})
	}
}

func runOverlayUpperReuse(t *testing.T, lower overlayLower) {
	layout := fixture.MustLayout(t, overlayLowerLayout)

	dir := env.WorkDir(t)
	tmpfsDir := filepath.Join(dir, "tmpfs")
	mountTmpfs(t, tmpfsDir)

	upperDir := filepath.Join(tmpfsDir, "upper")
	workDir := filepath.Join(tmpfsDir, "work")
	require.NoError(t, os.Mkdir(upperDir, 0o755))
	require.NoError(t, os.Mkdir(workDir, 0o755))

	const (
		fileCount     = 16
		appendedBytes = "written in the upper directory\n"
	)

	first := buildOverlayImage(t, dir, "first", layout, fileCount, "")
	second := buildOverlayImage(t, dir, "second", layout, fileCount, "e")

	require.True(t, t.Run("WriteUpperLayer", func(t *testing.T) {
		mergedDir := mountOverlay(t, lower, first, upperDir, workDir)
		for i := fileCount / 2; i < fileCount; i++ {
			appendFile(t, filepath.Join(mergedDir, fmt.Sprintf("f%02d", i)), appendedBytes)
		}
	}))

	tests := []struct {
		name               string
		verifyChangedFirst bool
	}{
		{
			name:               "ChangedFirst",
			verifyChangedFirst: true,
		},
		{
			name:               "UnchangedFirst",
			verifyChangedFirst: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			mergedDir := mountOverlay(t, lower, second, upperDir, workDir)

			for _, wantChanged := range []bool{tc.verifyChangedFirst, !tc.verifyChangedFirst} {
				for i := range fileCount {
					if (i >= fileCount/2) != wantChanged {
						continue
					}

					want := fmt.Sprintf("file %02d of the image\n", i)
					if wantChanged {
						want += appendedBytes
					}

					filePath := filepath.Join(mergedDir, fmt.Sprintf("f%02d", i))
					got, err := os.ReadFile(filePath)
					if assert.NoError(err) {
						assert.Equal(want, string(got), filePath)
					}
				}
			}
		})
	}
}

func mountTmpfs(t testing.TB, target string) {
	t.Helper()
	require.NoError(t, os.Mkdir(target, 0o755))
	require.NoError(t, unix.Mount("tmpfs", target, "tmpfs", 0, ""))
	t.Cleanup(func() { mount.Unmount(target) })
}

func mountOverlay(t testing.TB, lower overlayLower, image fixture.Image, upperDir, workDir string) string {
	t.Helper()
	lowerDir := lower.mount(t, image)
	mergedDir := filepath.Join(env.WorkDir(t), "merged")
	require.NoError(t, os.Mkdir(mergedDir, 0o755))

	options := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,index=off", lowerDir, upperDir, workDir)
	require.NoError(t, unix.Mount("overlay", mergedDir, "overlay", 0, options))
	t.Cleanup(func() { mount.Unmount(mergedDir) })

	return mergedDir
}

func buildOverlayImage(
	t testing.TB,
	dir, name string,
	layout fixture.Layout,
	fileCount int,
	extraFile string,
) fixture.Image {
	t.Helper()
	sourceDir := filepath.Join(dir, name, "source")
	require.NoError(t, os.MkdirAll(sourceDir, 0o755))

	if extraFile != "" {
		require.NoError(t, os.WriteFile(filepath.Join(sourceDir, extraFile), []byte("only in the second image\n"), 0o644))
	}

	for i := range fileCount {
		filePath := filepath.Join(sourceDir, fmt.Sprintf("f%02d", i))
		content := fmt.Sprintf("file %02d of the image\n", i)
		require.NoError(t, os.WriteFile(filePath, []byte(content), 0o644))
	}

	return fixture.BuildImage(t, filepath.Join(dir, name), sourceDir, layout)
}

func appendFile(t testing.TB, filePath, content string) {
	t.Helper()
	file, err := os.OpenFile(filePath, os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)

	_, writeErr := file.WriteString(content)
	closeErr := file.Close()
	require.NoError(t, writeErr)
	require.NoError(t, closeErr)
}
