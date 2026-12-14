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

func extractReferenceOnce(data []byte, dir string) error {
	type dirStamp struct {
		name     string
		resolved string
		modTime  time.Time
	}
	explicit := map[string]bool{}
	var dirStamps []dirStamp

	type whiteoutMeta struct {
		uid     int
		gid     int
		modTime time.Time
	}
	whiteoutMarkers := map[string]whiteoutMeta{}
	pruneWhiteouts := func(target string) {
		for k := range whiteoutMarkers {
			if k == target || strings.HasPrefix(k, target+"/") {
				delete(whiteoutMarkers, k)
			}
		}
	}

	normalize := func(hdr *tar.Header) (bool, error) {
		switch hdr.Typeflag {
		case tar.TypeGNUSparse, tar.TypeCont:
			hdr.Typeflag = tar.TypeReg

		case typeGNUDumpDir:
			hdr.Typeflag = tar.TypeDir
		}

		parent, base := filepath.Split(hdr.Name)
		if !strings.HasPrefix(base, ".wh.") {
			resolved, err := fs.RootPath(dir, parent)
			if err == nil {
				target := filepath.Join(resolved, base)
				if hdr.Typeflag == tar.TypeDir {
					explicit[target] = true
					dirStamps = append(dirStamps, dirStamp{name: hdr.Name, resolved: target, modTime: hdr.ModTime})
				} else {
					// Replacing an existing directory with a non-directory removes
					// any whiteout markers recorded earlier inside that subtree.
					pruneWhiteouts(target)
				}
			} else if errors.Is(err, unix.ELOOP) {
				return false, err
			}
		}

		return true, nil
	}

	// Mirror `nydus build --source-type tar`: intercept all `.wh.*` entries
	// before file creation (matching containerd's convertWhiteout), eclipse an
	// earlier same-layer target on a direct `.wh.<victim>`, and materialize
	// inert zero-byte whiteout markers after Apply finishes.
	removedByWhiteout := map[string]bool{}
	keepWhiteouts := func(hdr *tar.Header, path string) (bool, error) {
		base := filepath.Base(path)
		if !strings.HasPrefix(base, ".wh.") {
			return true, nil
		}
		if base != ".wh..wh..opq" {
			victim := base[len(".wh."):]
			if !strings.HasPrefix(victim, ".wh.") {
				target := filepath.Join(filepath.Dir(path), victim)
				if _, lerr := os.Lstat(target); lerr == nil {
					removedByWhiteout[target] = true
				}
				if err := os.RemoveAll(target); err != nil {
					return false, err
				}
				pruneWhiteouts(target)
				for k := range explicit {
					if k == target || strings.HasPrefix(k, target+"/") {
						delete(explicit, k)
					}
				}
			}
		}
		whiteoutMarkers[path] = whiteoutMeta{uid: hdr.Uid, gid: hdr.Gid, modTime: hdr.ModTime}
		return false, nil
	}

	_, err := archive.Apply(context.Background(), dir, bytes.NewReader(data),
		archive.WithFilter(normalize), archive.WithConvertWhiteout(keepWhiteouts))

	isRemoved := func(p string) bool {
		for target := range removedByWhiteout {
			if p == target || strings.HasPrefix(p, target+"/") {
				return true
			}
		}
		return false
	}
	restampAborted := false
	if errors.Is(err, unix.ENOENT) {
		// `nydus build` permissively skips end-of-layer directory mtime
		// restamping for directories deleted by a same-layer whiteout.
		const prefix = "failed call to UtimesNanoAt for "
		if rest, ok := strings.CutPrefix(err.Error(), prefix); ok {
			if failedPath, _, ok := strings.Cut(rest, ":"); ok && isRemoved(failedPath) {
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

	zero := []unix.Timespec{{}, {}}
	for markerPath, wm := range whiteoutMarkers {
		if _, lerr := os.Lstat(markerPath); errors.Is(lerr, os.ErrNotExist) {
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
			uid := int(uint32(wm.uid))
			gid := int(uint32(wm.gid))
			if uint32(wm.uid) == math.MaxUint32 {
				uid = 0
			}
			if uint32(wm.gid) == math.MaxUint32 {
				gid = 0
			}
			if cerr := os.Lchown(markerPath, uid, gid); cerr != nil {
				return cerr
			}
			ts := unix.Timespec{}
			if sec := wm.modTime.Unix(); sec >= 0 && sec <= math.MaxInt64/1_000_000_000 {
				ts = unix.Timespec{Sec: sec, Nsec: int64(wm.modTime.Nanosecond())}
			}
			if uerr := unix.UtimesNanoAt(unix.AT_FDCWD, markerPath, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW); uerr != nil {
				return uerr
			}
		}
	}

	// `archive.Apply` aborts its final directory-mtime loop on the first
	// ENOENT, leaving subsequent explicit directories unstamped; and a
	// same-layer whiteout removing a symlink can redirect an earlier dir
	// header away from its original directory (whose disk mtime was bumped by
	// later child writes). Re-apply the surviving directory timestamps so the
	// reference matches `nydus build`.
	if restampAborted || len(removedByWhiteout) > 0 || len(whiteoutMarkers) > 0 {
		stampPath := func(p string, modTime time.Time) error {
			ts := unix.Timespec{}
			if sec := modTime.Unix(); sec >= 0 && sec <= math.MaxInt64/1_000_000_000 {
				ts = unix.Timespec{Sec: sec, Nsec: int64(modTime.Nanosecond())}
			}
			explicit[p] = true
			return unix.UtimesNanoAt(unix.AT_FDCWD, p, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW)
		}
		for _, ds := range dirStamps {
			p, rerr := fs.RootPath(dir, ds.name)
			if rerr != nil {
				return rerr
			}
			if p == dir {
				continue
			}
			if p != ds.resolved && !isRemoved(ds.resolved) {
				if rstat, rerr := os.Lstat(ds.resolved); rerr == nil && rstat.IsDir() {
					if uerr := stampPath(ds.resolved, ds.modTime); uerr != nil {
						return uerr
					}
				}
			}
			if _, lerr := os.Lstat(p); errors.Is(lerr, os.ErrNotExist) {
				if isRemoved(ds.resolved) || isRemoved(p) {
					continue
				}
				return lerr
			}
			if uerr := stampPath(p, ds.modTime); uerr != nil {
				return uerr
			}
		}
	}

	return filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.IsDir() || path == dir || explicit[path] {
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
			content := &markedZeros{size: c.size, marks: []int64{0, 2<<20 - 4, 1<<32 - 4, 1 << 32, c.size - 8}}
			pr, pw := io.Pipe()
			defer func() { _ = pr.Close() }()

			go func() {
				tw := tar.NewWriter(pw)

				err := tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644, Size: c.size,
					ModTime: time.Unix(1700000000, 0), Format: c.format})

				if err == nil {
					_, err = io.Copy(tw, content)
				}

				if err == nil {
					err = tw.Close()
				}

				_ = pw.CloseWithError(err)
			}()

			work := t.TempDir()
			img, err := fixture.PackTar(t, pr, work, layout.compressor, layout.chunkSize)
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			st, err := os.Stat(img.Blob(t))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.Less(t, st.Size(), int64(64<<20)) {
				t.FailNow()
			}

			var root string
			if layout.kernelOnly {
				root = filepath.Join(work, "kernel")
				mount.EROFS(t, root, img.Bootstrap, img.Blobs)
			} else {
				root = mount.Mount(t, mount.FUSE{}, img, mount.Options{Mode: mount.Blob}).Root
			}

			f, err := os.Open(filepath.Join(root, "big"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}

			defer func() { _ = f.Close() }()
			fi, err := f.Stat()
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			if !assert.Equal(t, c.size, fi.Size()) {
				t.FailNow()
			}

			var ust unix.Stat_t
			if assert.NoError(t, unix.Fstat(int(f.Fd()), &ust)) {
				assert.Equal(t, c.size, ust.Size)
			}

			for _, mark := range append(content.marks, 3<<30, c.size/2+1) {
				off := max(mark-16, 0)
				want, got := make([]byte, 4096), make([]byte, 4096)
				n, err := f.ReadAt(got, off)
				if !errors.Is(err, io.EOF) {
					assert.NoError(t, err)
				}
				if !assert.Equal(t, int(min(int64(len(got)), c.size-off)), n) {
					t.FailNow()
				}

				content.fill(want[:n], off)
				assert.True(t, bytes.Equal(want[:n], got[:n]))
			}
		})
	}
}

func TestGzipTarEROFS(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))

	plain, err := writeGoTar(
		tarEntry{hdr: tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1700000000, 0)}},
		tarEntry{hdr: tar.Header{Name: "dir/hello.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 12, ModTime: time.Unix(1700000000, 0)}, body: []byte("hello erofs\n")},
		tarEntry{hdr: tar.Header{Name: "dir/link.txt", Typeflag: tar.TypeLink, Linkname: "dir/hello.txt", Mode: 0o644, ModTime: time.Unix(1700000000, 0)}},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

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

	gzipMagicTar, err := writeGoTar(
		tarEntry{
			hdr:  tar.Header{Name: "\x1f\x8b\x08file", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3, ModTime: time.Unix(1700000000, 0), Format: tar.FormatGNU},
			body: []byte("abc"),
		},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}

	// Same raw tar with trailing garbage after NUL in the checksum field
	// ("xxxxxx\x00X"): Go archive/tar and Rust tar_normalize truncate octal
	// fields at the first NUL byte.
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
	plain, err := writeGoTar(
		tarEntry{
			hdr:  tar.Header{Name: "\x1f\x8b\x08file", Typeflag: tar.TypeReg, Mode: 0o644, Size: 3, ModTime: time.Unix(1700000000, 0), Format: tar.FormatGNU},
			body: []byte("abc"),
		},
	)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	nulChecksum := append([]byte(nil), plain...)
	nulChecksum[154] = 0
	nulChecksum[155] = 'X'

	// Leading NUL-padded checksum field (e.g. "\x00\x0012345\x00"): both Go
	// archive/tar and Rust parse_octal trim leading/trailing spaces and NULs
	// before truncating any internal NUL.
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
			// Separate assertions: (1) Go archive/tar reads it as raw tar,
			// (2) gunzipLayer routes it without gunzipping, (3) nydus build
			// converts and mounts it identically.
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
			// Include a real hardlink target so an invalid sparse link is not
			// rejected incidentally for referring to a missing inode.
			layer := rawTarHeader("target", tar.TypeReg, 0, false, nil)
			pax := paxRecords(map[string]string{"GNU.sparse.major": "0", "GNU.sparse.minor": "1", "GNU.sparse.numblocks": "0", "GNU.sparse.realsize": "8"})
			layer = append(layer, rawTarHeader("PaxHeaders/m", tar.TypeXHeader, int64(len(pax)), false, nil)...)
			layer = append(layer, pax...)
			layer = append(layer, make([]byte, -len(pax)&511)...)
			layer = append(layer, rawTarHeader("m", kind, 0, false, func(h []byte) { copy(h[157:257], "target") })...)
			layer = append(layer, make([]byte, 1024)...)
			r := tar.NewReader(bytes.NewReader(layer))
			if !assert.NoError(t, func() error { _, err := r.Next(); return err }()) {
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
					verifyMergedTree(t, img, ref, exempt, true, true)
				}
				return
			}
			assert.ErrorIs(t, readErr, tar.ErrHeader)
			_, err := tryBuildTarLayer(t, env.WorkDir(t), filepath.Join(env.WorkDir(t), "layer.boot"), layer, randomMergeLayouts[0])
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
