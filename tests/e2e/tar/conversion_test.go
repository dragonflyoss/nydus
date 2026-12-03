package tar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/continuity/fs"
	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fstest"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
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
		requireRejected(t, packErr, goErr)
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

		requireRejected(t, packErr, err)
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
		if l.kernelOnly {
			mount.MustHaveEROFS(t, img.Layout)
			kernel := filepath.Join(work, "kernel")
			mount.EROFS(t, kernel, img.Bootstrap, img.Blobs)
			fstest.DiffTree(t, reference, kernel)
		} else {
			t.Run("Kernel", func(t *testing.T) {
				mount.MustHaveEROFS(t, img.Layout)
				kernel := filepath.Join(work, "kernel")
				mount.EROFS(t, kernel, img.Bootstrap, img.Blobs)
				fstest.DiffTree(t, reference, kernel)
			})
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

func requireRejected(t *testing.T, packErr, reason error) {
	t.Helper()
	if !assert.Errorf(t, packErr, "reference rejected tar: %v", reason) {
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

func gunzipLayer(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
		return data, nil
	}

	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}

	return io.ReadAll(zr)
}

var errTarUnsupported = errors.New("reference depends on the host filesystem")

// extractReference unpacks a single layer tarball into dir using containerd's
// archive.Apply.
//
// Linux's filename_lookup() does not reset nd.total_link_count when an
// RCU-walk aborts with -ECHILD (e.g. because a concurrent mount/umount in a
// parallel subtest bumped mount_lock) and falls back to ref-walk. A valid path
// that traverses up to MAXSYMLINKS (40) symlinks — such as
// parent-symlink-follows-40 — can therefore fail lstat(2) with a spurious
// ELOOP. When archive.Apply returns ELOOP, re-probe the failing path before
// wiping dir: a genuine loop or >40-link chain returns ELOOP on every probe,
// while a spurious RCU-retry ELOOP succeeds on re-probe and we retry cleanly.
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
	explicit := map[string]bool{}

	normalize := func(hdr *tar.Header) (bool, error) {
		switch hdr.Typeflag {
		case tar.TypeGNUSparse, tar.TypeCont:
			hdr.Typeflag = tar.TypeReg

		case typeGNUDumpDir:
			hdr.Typeflag = tar.TypeDir
		}

		if hdr.Typeflag == tar.TypeDir {
			parent, base := filepath.Split(hdr.Name)
			resolved, err := fs.RootPath(dir, parent)
			if err == nil {
				explicit[filepath.Join(resolved, base)] = true
			} else if errors.Is(err, unix.ELOOP) {
				return false, err
			}
		}

		return true, nil
	}

	keepWhiteouts := func(*tar.Header, string) (bool, error) { return true, nil }

	_, err := archive.Apply(context.Background(), dir, bytes.NewReader(data),
		archive.WithFilter(normalize), archive.WithConvertWhiteout(keepWhiteouts))

	if err != nil {
		if errors.Is(err, unix.ENOSPC) && strings.Contains(err.Error(), "failed to setxattr") {
			return fmt.Errorf("%w: %v", errTarUnsupported, err)
		}

		return err
	}

	zero := []unix.Timespec{{}, {}}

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
		_, werr := gw.Write(in)
		assert.NoError(t, werr)
		assert.NoError(t, gw.Close())
		return b.Bytes()
	}

	single := gzipBytes(plain)
	half := len(plain) / 2
	multiMember := append(gzipBytes(plain[:half]), gzipBytes(plain[half:])...)
	truncated := single[:len(single)-12]
	corruptCRC := append([]byte(nil), single...)
	corruptCRC[len(corruptCRC)-6] ^= 0xff

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"single-member", single},
		{"multi-member", multiMember},
		{"truncated", truncated},
		{"corrupt-crc", corruptCRC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requireVerdict(t, erofsLZ4Layout.checkTarConversion(t, tc.data))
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
