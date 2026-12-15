package tar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/continuity/fs"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

type tarLayout struct {
	compressor string
	chunkSize  uint32
	kernelOnly bool
}

var erofsLZ4Layout = tarLayout{compressor: "erofs-lz4", kernelOnly: true}

var tarLayouts = map[string]tarLayout{
	"none":       {compressor: "none"},
	"lz4":        {compressor: "lz4"},
	"zstd-64k":   {chunkSize: 64 << 10},
	"erofs-none": {compressor: "erofs-none"},
	"erofs-lz4":  {compressor: "erofs-lz4"},
	"erofs-zstd": {compressor: "erofs-zstd"},
}

type tarOutcome int

const (
	tarConverted tarOutcome = iota
	tarRejected
	tarOverBudget
	tarUnjudged

	tarBudget      = 1 << 30
	typeGNUDumpDir = 'D'
)

func (l tarLayout) checkTarConversion(t *testing.T, data []byte) tarOutcome {
	t.Helper()
	layer, goErr := gunzipLayer(data)

	var expanded int64
	if goErr == nil {
		expanded, goErr = scanGoTar(layer)
	}

	if goErr == nil && expanded > tarBudget {
		t.Logf("not converted: expands past the %d-byte budget", tarBudget)
		return tarOverBudget
	}

	work := t.TempDir()
	img, packErr := fixture.PackTar(t, bytes.NewReader(data), work, l.compressor, l.chunkSize)

	if goErr != nil {
		requireRejected(t, packErr)
		return tarRejected
	}

	reference := filepath.Join(work, "reference")
	if !assert.NoError(t, os.Mkdir(reference, 0o755)) {
		t.FailNow()
	}

	if err := extractReference(layer, reference); err != nil {
		if errors.Is(err, errTarUnsupported) {
			expectNoCrash(t, packErr)
			t.Logf("not judged: %v", err)
			return tarUnjudged
		}

		requireRejected(t, packErr)
		return tarRejected
	}

	if !assert.NoError(t, packErr) {
		t.FailNow()
	}

	if !l.kernelOnly {
		mnt := mount.Mount(t, mount.FUSE{}, img, mount.Options{Mode: mount.Blob})
		fstest.DiffTree(t, reference, mnt.Root)

		mnt.Unmount()
	}

	if img.Layout.Native {
		verifyKernel := func(t *testing.T) {
			t.Helper()
			mount.MustHaveEROFS(t, img.Layout)
			kernel := filepath.Join(work, "kernel")
			mount.EROFS(t, kernel, img.Bootstrap, img.Blobs)
			fstest.DiffTree(t, reference, kernel)
		}

		if l.kernelOnly {
			verifyKernel(t)
		} else {
			t.Run("Kernel", verifyKernel)
		}
	}

	return tarConverted
}

func requireVerdict(t *testing.T, outcome tarOutcome) {
	t.Helper()
	assert.NotEqual(t, tarOverBudget, outcome)
	if outcome == tarUnjudged {
		env.Skipf(t, "the host filesystem cannot hold the reference tree")
	}
}

func requireRejected(t *testing.T, packErr error) {
	t.Helper()
	if !assert.Error(t, packErr) {
		t.FailNow()
	}

	expectNoCrash(t, packErr)
}

func expectNoCrash(t *testing.T, packErr error) {
	t.Helper()
	var exitErr *exec.ExitError
	if errors.As(packErr, &exitErr) {
		code := exitErr.ExitCode()
		assert.NotContains(t, []int{101, -1}, code)
	}
}

func scanGoTar(data []byte) (int64, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var expanded int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return expanded, nil
		}
		if err != nil {
			return expanded, err
		}

		switch hdr.Typeflag {
		case tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeBlock, tar.TypeDir, tar.TypeFifo:
			continue
		}

		if expanded > tarBudget || hdr.Size > tarBudget-expanded {
			expanded = tarBudget + 1
			continue
		}

		expanded += hdr.Size

		if _, err := io.Copy(io.Discard, tr); err != nil {
			return expanded, err
		}
	}
}

// isValidTarHeaderBlock reports whether blk begins with a 512-byte tar header
// whose octal checksum matches either the unsigned or signed byte sum,
// matching nydus/src/build/tar_normalize.rs::is_valid_tar_header_block.
func isValidTarHeaderBlock(blk []byte) bool {
	if len(blk) < 512 {
		return false
	}
	field := bytes.Trim(blk[148:156], " \x00")
	if i := bytes.IndexByte(field, 0); i >= 0 {
		field = field[:i]
	}
	if len(field) == 0 {
		return false
	}
	var want int64
	for _, b := range field {
		if b < '0' || b > '7' {
			return false
		}
		want = want*8 + int64(b-'0')
	}
	var unsignedSum, signedSum int64
	for i := range 512 {
		b := blk[i]
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsignedSum += int64(b)
		signedSum += int64(int8(b))
	}
	return want == unsignedSum || want == signedSum
}

// gunzipLayer mirrors `nydus build --source-type tar`'s gzip vs raw-tar
// sniffing: 3-byte DEFLATE gzip magic (1f 8b 08) unless the first 512-byte
// block is itself a valid tar header (note containerd's DetectCompression
// does not have the tar-header exception).
func gunzipLayer(data []byte) ([]byte, error) {
	if len(data) < 3 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 0x08 || isValidTarHeaderBlock(data) {
		return data, nil
	}

	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	return io.ReadAll(zr)
}

var errTarUnsupported = errors.New("reference depends on the host filesystem")

func extractReference(data []byte, dir string) error {
	const maxSpuriousRetries = 64

	var err error
	for attempt := range maxSpuriousRetries {
		if attempt > 0 {
			if rmErr := os.RemoveAll(dir); rmErr != nil {
				return rmErr
			}
			if mkErr := os.Mkdir(dir, 0o755); mkErr != nil {
				return mkErr
			}
		}

		err = extractReferenceOnce(data, dir)
		if !errors.Is(err, unix.ELOOP) || !isSpuriousELOOP(err) {
			return err
		}
	}

	return err
}

func isSpuriousELOOP(err error) bool {
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path == "" {
		return false
	}

	probe := os.Stat
	if pathErr.Op == "lstat" {
		probe = os.Lstat
	}

	const probeAttempts = 16
	for range probeAttempts {
		if _, probeErr := probe(pathErr.Path); !errors.Is(probeErr, unix.ELOOP) {
			return true
		}
	}

	return false
}

type dirStamp struct {
	name     string
	resolved string
	modTime  time.Time
}

type whiteoutMeta struct {
	uid     int
	gid     int
	modTime time.Time
}

type refExtractor struct {
	dir               string
	explicit          map[string]bool
	dirStamps         []dirStamp
	whiteoutMarkers   map[string]whiteoutMeta
	removedByWhiteout map[string]bool
}

func (e *refExtractor) filter(hdr *tar.Header) (bool, error) {
	switch hdr.Typeflag {
	case tar.TypeGNUSparse, tar.TypeCont:
		hdr.Typeflag = tar.TypeReg
	case typeGNUDumpDir:
		hdr.Typeflag = tar.TypeDir
	}

	parent, base := filepath.Split(hdr.Name)
	if !strings.HasPrefix(base, ".wh.") {
		resolved, err := fs.RootPath(e.dir, parent)
		if err == nil {
			target := filepath.Join(resolved, base)
			if hdr.Typeflag == tar.TypeDir {
				e.explicit[target] = true
				e.dirStamps = append(e.dirStamps, dirStamp{name: hdr.Name, resolved: target, modTime: hdr.ModTime})
			} else {
				for k := range e.whiteoutMarkers {
					if k == target || strings.HasPrefix(k, target+"/") {
						delete(e.whiteoutMarkers, k)
					}
				}
			}
		} else if errors.Is(err, unix.ELOOP) {
			return false, err
		}
	}

	return true, nil
}

func (e *refExtractor) convertWhiteout(hdr *tar.Header, path string) (bool, error) {
	base := filepath.Base(path)
	if !strings.HasPrefix(base, ".wh.") {
		return true, nil
	}
	if base != ".wh..wh..opq" {
		victim := base[len(".wh."):]
		if !strings.HasPrefix(victim, ".wh.") {
			target := filepath.Join(filepath.Dir(path), victim)
			if _, err := os.Lstat(target); err == nil {
				e.removedByWhiteout[target] = true
			}
			if err := os.RemoveAll(target); err != nil {
				return false, err
			}
			for k := range e.whiteoutMarkers {
				if k == target || strings.HasPrefix(k, target+"/") {
					delete(e.whiteoutMarkers, k)
				}
			}
			for k := range e.explicit {
				if k == target || strings.HasPrefix(k, target+"/") {
					delete(e.explicit, k)
				}
			}
		}
	}
	e.whiteoutMarkers[path] = whiteoutMeta{uid: hdr.Uid, gid: hdr.Gid, modTime: hdr.ModTime}

	return false, nil
}

func (e *refExtractor) isRemoved(p string) bool {
	for target := range e.removedByWhiteout {
		if p == target || strings.HasPrefix(p, target+"/") {
			return true
		}
	}
	return false
}

func (e *refExtractor) stampPath(p string, modTime time.Time) error {
	var ts unix.Timespec
	if sec := modTime.Unix(); sec >= 0 && sec <= math.MaxInt64/1_000_000_000 {
		ts = unix.Timespec{Sec: sec, Nsec: int64(modTime.Nanosecond())}
	}
	e.explicit[p] = true

	return unix.UtimesNanoAt(unix.AT_FDCWD, p, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
}

func extractReferenceOnce(data []byte, dir string) error {
	ex := &refExtractor{
		dir:               dir,
		explicit:          map[string]bool{},
		whiteoutMarkers:   map[string]whiteoutMeta{},
		removedByWhiteout: map[string]bool{},
	}

	_, err := archive.Apply(context.Background(), dir, bytes.NewReader(data),
		archive.WithFilter(ex.filter), archive.WithConvertWhiteout(ex.convertWhiteout))

	restampAborted := false
	if errors.Is(err, unix.ENOENT) {
		const prefix = "failed call to UtimesNanoAt for "
		if rest, ok := strings.CutPrefix(err.Error(), prefix); ok {
			if failedPath, _, ok := strings.Cut(rest, ":"); ok && ex.isRemoved(failedPath) {
				err = nil
				restampAborted = true
			}
		}
	}
	if err != nil {
		if errors.Is(err, unix.ENOSPC) && strings.Contains(err.Error(), "failed to setxattr") {
			return fmt.Errorf("%w: %v", errTarUnsupported, err)
		}

		return err
	}

	for markerPath, wm := range ex.whiteoutMarkers {
		if _, lerr := os.Lstat(markerPath); !errors.Is(lerr, os.ErrNotExist) {
			continue
		}
		if fi, perr := os.Lstat(filepath.Dir(markerPath)); perr != nil || !fi.IsDir() {
			continue
		}
		f, cerr := os.OpenFile(markerPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if cerr != nil {
			return cerr
		}
		if cerr := f.Close(); cerr != nil {
			return cerr
		}
		_ = unix.Lremovexattr(markerPath, "system.posix_acl_access")
		if cerr := os.Chmod(markerPath, 0o644); cerr != nil {
			return cerr
		}
		uid, gid := int(uint32(wm.uid)), int(uint32(wm.gid))
		if uint32(wm.uid) == math.MaxUint32 {
			uid = 0
		}
		if uint32(wm.gid) == math.MaxUint32 {
			gid = 0
		}
		if cerr := os.Lchown(markerPath, uid, gid); cerr != nil {
			return cerr
		}
		var ts unix.Timespec
		if sec := wm.modTime.Unix(); sec >= 0 && sec <= math.MaxInt64/1_000_000_000 {
			ts = unix.Timespec{Sec: sec, Nsec: int64(wm.modTime.Nanosecond())}
		}
		if uerr := unix.UtimesNanoAt(unix.AT_FDCWD, markerPath, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW); uerr != nil {
			return uerr
		}
	}

	if restampAborted || len(ex.removedByWhiteout) > 0 || len(ex.whiteoutMarkers) > 0 {
		for _, ds := range ex.dirStamps {
			p, rerr := fs.RootPath(dir, ds.name)
			if rerr != nil {
				return rerr
			}
			if p == dir {
				continue
			}
			if p != ds.resolved && !ex.isRemoved(ds.resolved) {
				if rstat, rerr := os.Lstat(ds.resolved); rerr == nil && rstat.IsDir() {
					if uerr := ex.stampPath(ds.resolved, ds.modTime); uerr != nil {
						return uerr
					}
				}
			}
			if _, lerr := os.Lstat(p); errors.Is(lerr, os.ErrNotExist) {
				if ex.isRemoved(ds.resolved) || ex.isRemoved(p) {
					continue
				}
				return lerr
			}
			if uerr := ex.stampPath(p, ds.modTime); uerr != nil {
				return uerr
			}
		}
	}

	zero := []unix.Timespec{{}, {}}
	return filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.IsDir() || path == dir || ex.explicit[path] {
			return err
		}

		return unix.UtimesNanoAt(unix.AT_FDCWD, path, zero, unix.AT_SYMLINK_NOFOLLOW)
	})
}

func TestLargeFiles(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	testLargeFiles(t, tarLayout{})
}

func TestLargeFilesEROFS(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
	testLargeFiles(t, erofsLZ4Layout)
}

func streamMarkedZeroTar(name string, size int64, format tar.Format, marks []int64) (*markedZeros, io.ReadCloser) {
	content := &markedZeros{size: size, marks: marks}
	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		err := tw.WriteHeader(&tar.Header{
			Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: size,
			ModTime: tarMtime, Format: format,
		})
		if err == nil {
			_, err = io.Copy(tw, content)
		}
		if err == nil {
			err = tw.Close()
		}
		_ = pw.CloseWithError(err)
	}()

	return content, pr
}

func verifyMarkedZeroFile(t *testing.T, path string, size int64, content *markedZeros, extraMarks ...int64) {
	t.Helper()
	f, err := os.Open(path)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if !assert.NoError(t, err) || !assert.Equal(t, size, fi.Size()) {
		t.FailNow()
	}
	var ust unix.Stat_t
	if assert.NoError(t, unix.Fstat(int(f.Fd()), &ust)) {
		assert.Equal(t, size, ust.Size)
	}

	for _, mark := range append(append([]int64{}, content.marks...), extraMarks...) {
		off := max(mark-16, 0)
		want, got := make([]byte, 4096), make([]byte, 4096)
		n, rerr := f.ReadAt(got, off)
		if !errors.Is(rerr, io.EOF) {
			assert.NoError(t, rerr)
		}
		if !assert.Equal(t, int(min(int64(len(got)), size-off)), n) {
			t.FailNow()
		}
		content.fill(want[:n], off)
		assert.True(t, bytes.Equal(want[:n], got[:n]))
	}
}

func testLargeFiles(t *testing.T, layout tarLayout) {
	for _, c := range []struct {
		name   string
		size   int64
		format tar.Format
	}{
		{"ustar-8GiB-1", 1<<33 - 1, tar.FormatUSTAR},
		{"pax-8GiB", 1 << 33, tar.FormatPAX},
		{"gnu-8GiB", 1 << 33, tar.FormatGNU},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			content, pr := streamMarkedZeroTar("big", c.size, c.format, []int64{0, 2<<20 - 4, 1<<32 - 4, 1 << 32, c.size - 8})
			defer func() { _ = pr.Close() }()

			work := t.TempDir()
			img, err := fixture.PackTar(t, pr, work, layout.compressor, layout.chunkSize)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			st, err := os.Stat(img.Blob(t))
			if !assert.NoError(t, err) || !assert.Less(t, st.Size(), int64(64<<20)) {
				t.FailNow()
			}

			var root string
			if layout.kernelOnly {
				root = filepath.Join(work, "kernel")
				mount.EROFS(t, root, img.Bootstrap, img.Blobs)
			} else {
				root = mount.Mount(t, mount.FUSE{}, img, mount.Options{Mode: mount.Blob}).Root
			}

			verifyMarkedZeroFile(t, filepath.Join(root, "big"), c.size, content, 3<<30, c.size/2+1)
		})
	}
}

func TestGzipTarEROFS(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))

	plain := tarLayer(t,
		tarDir("dir/", 0o755),
		tarReg("dir/hello.txt", "hello erofs\n"),
		tarLink("dir/link.txt", "dir/hello.txt"),
	)

	gzipBytes := func(in []byte) []byte {
		var b bytes.Buffer
		gw := gzip.NewWriter(&b)
		if _, werr := gw.Write(in); !assert.NoError(t, werr) {
			t.FailNow()
		}
		if !assert.NoError(t, gw.Close()) {
			t.FailNow()
		}

		return b.Bytes()
	}

	single := gzipBytes(plain)
	half := len(plain) / 2
	multiMember := append(gzipBytes(plain[:half]), gzipBytes(plain[half:])...)
	truncated := single[:len(single)-12]
	corruptCRC := append([]byte(nil), single...)
	corruptCRC[len(corruptCRC)-6] ^= 0xff

	gzipMagicTar := tarLayer(t, tarReg("\x1f\x8b\x08file", "abc").withFormat(tar.FormatGNU))
	gzipMagicNulChecksumTar := append([]byte(nil), gzipMagicTar...)
	gzipMagicNulChecksumTar[154] = 0
	gzipMagicNulChecksumTar[155] = 'X'

	tests := []struct {
		name string
		data []byte
	}{
		{name: "single-member", data: single},
		{name: "multi-member", data: multiMember},
		{name: "truncated", data: truncated},
		{name: "corrupt-crc", data: corruptCRC},
		{name: "raw-tar-gzip-magic-filename", data: gzipMagicTar},
		{name: "raw-tar-gzip-magic-nul-checksum", data: gzipMagicNulChecksumTar},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requireVerdict(t, erofsLZ4Layout.checkTarConversion(t, tc.data))
		})
	}
}

// TestRawTarGzipMagicSniffing verifies that an uncompressed tar whose first
// member filename starts with the 3-byte gzip magic (1f 8b 08) — including
// when its octal checksum field has trailing non-NUL bytes after a NUL
// terminator — is routed as raw tar by both `nydus build` and the E2E
// `gunzipLayer` helper (and mounts with identical content via FUSE).
func TestRawTarGzipMagicSniffing(t *testing.T) {
	t.Parallel()
	plain := tarLayer(t, tarReg("\x1f\x8b\x08file", "abc").withFormat(tar.FormatGNU))
	nulChecksum := append([]byte(nil), plain...)
	nulChecksum[154] = 0
	nulChecksum[155] = 'X'

	leadingNulChecksum := append([]byte(nil), plain...)
	trimmedSum := bytes.Trim(leadingNulChecksum[148:156], " \x00")
	if i := bytes.IndexByte(trimmedSum, 0); i >= 0 {
		trimmedSum = trimmedSum[:i]
	}
	digits := string(bytes.TrimLeft(trimmedSum, "0"))
	clear(leadingNulChecksum[148:156])
	copy(leadingNulChecksum[155-len(digits):155], digits)

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "standard-checksum", data: plain},
		{name: "leading-nul-padded-checksum", data: leadingNulChecksum},
		{name: "nul-terminated-checksum-with-trailing-byte", data: nulChecksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, rawErr := scanGoTar(tc.data)
			assert.NoError(t, rawErr, "raw Go tar reader must accept input")
			routed, routeErr := gunzipLayer(tc.data)
			assert.NoError(t, routeErr, "gunzipLayer must route valid tar header as raw tar")
			assert.Equal(t, tc.data, routed)
			requireVerdict(t, tarLayouts["none"].checkTarConversion(t, tc.data))
		})
	}
}

func TestPAXSparseHeaderOnlyTypes(t *testing.T) {
	t.Parallel()
	for _, kind := range []byte{tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo} {
		t.Run(fmt.Sprintf("type-%c", kind), func(t *testing.T) {
			t.Parallel()
			layer := rawTarHeader("target", tar.TypeReg, 0, false, nil)
			pax := paxRecords(map[string]string{"GNU.sparse.major": "0", "GNU.sparse.minor": "1", "GNU.sparse.numblocks": "0", "GNU.sparse.realsize": "8"})
			layer = append(layer, rawTarHeader("PaxHeaders/m", tar.TypeXHeader, int64(len(pax)), false, nil)...)
			layer = append(layer, pax...)
			layer = append(layer, make([]byte, -len(pax)&511)...)
			layer = append(layer, rawTarHeader("m", kind, 0, false, func(h []byte) { copy(h[157:257], "target") })...)
			layer = append(layer, emptyTar...)

			r := tar.NewReader(bytes.NewReader(layer))
			_, err := r.Next()
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			_, readErr := r.Next()
			if kind == tar.TypeReg {
				if !assert.NoError(t, readErr) {
					t.FailNow()
				}
				data, err := io.ReadAll(r)
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				assert.Equal(t, make([]byte, 8), data)
				if os.Geteuid() == 0 {
					ref, exempt, err := overlayOracle(t, env.WorkDir(t), [][]byte{layer})
					if !assert.NoError(t, err) {
						t.FailNow()
					}
					img := buildMergedImage(t, env.WorkDir(t), fixture.MustLayout(t, "erofs-lz4"), [][]byte{layer})
					verifyMergedTree(t, img, ref, exempt, true)
				}
				return
			}
			assert.ErrorIs(t, readErr, tar.ErrHeader)
			_, err = tryBuildTarLayer(t, env.WorkDir(t), filepath.Join(env.WorkDir(t), "layer.boot"), layer, layoutTarEROFS)
			assert.Error(t, err, "PAX sparse on header-only type %c must be rejected", kind)
		})
	}
}

type markedZeros struct {
	size  int64
	marks []int64
	pos   int64
}

func (m *markedZeros) Read(p []byte) (int, error) {
	if m.pos >= m.size {
		return 0, io.EOF
	}

	n := int(min(int64(len(p)), m.size-m.pos))
	m.fill(p[:n], m.pos)
	m.pos += int64(n)

	return n, nil
}

func (m *markedZeros) fill(p []byte, off int64) {
	clear(p)

	for i, mark := range m.marks {
		for j := range int64(8) {
			if at := mark + j - off; at >= 0 && at < int64(len(p)) {
				p[at] = byte('A' + i)
			}
		}
	}
}
