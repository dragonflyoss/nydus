package tar

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/containerd/containerd/v2/pkg/archive"
	"github.com/containerd/continuity/fs"
	"github.com/containerd/continuity/fs/fstest"

	"github.com/dragonflyoss/nydus/tests/e2e/util/env"
	"github.com/dragonflyoss/nydus/tests/e2e/util/fixture"
	"github.com/dragonflyoss/nydus/tests/e2e/util/mount"
)

func TestContinuityFSSuite(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	fstest.FSSuite(t, &nydusLayerApplier{t: t})
}

func TestContinuityFSSuiteMergeEROFS(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
	fstest.FSSuite(t, &nydusMergeApplier{t: t})
}

func TestContinuityFSSuiteNoParentsEROFS(t *testing.T) {
	t.Parallel()
	mount.MustHaveEROFS(t, fixture.MustLayout(t, "erofs-lz4"))
	fstest.FSSuite(t, &nydusMergeApplier{t: t, stripUnchangedParents: true})
}

func TestContinuityFSSuiteMergeFUSE(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	fstest.FSSuite(t, &nydusMergeApplier{t: t, useFUSE: true})
}

func TestContinuityFSSuiteNoParentsFUSE(t *testing.T) {
	t.Parallel()
	mount.FUSE{}.Require(t)
	fstest.FSSuite(t, &nydusMergeApplier{t: t, stripUnchangedParents: true, useFUSE: true})
}

type nydusMergeApplier struct {
	t                     *testing.T
	stripUnchangedParents bool
	useFUSE               bool
	work                  string
	blobDir               string
	prevTree              string
	blobs                 []string
	stepIdx               int
}

func (a *nydusMergeApplier) TestContext(ctx context.Context) (context.Context, func(), error) {
	work, err := os.MkdirTemp("", "fssuite-merge-")
	if err != nil {
		return nil, nil, err
	}

	prev, err := os.MkdirTemp(work, "prev-")
	if err != nil {
		_ = os.RemoveAll(work)
		return nil, nil, err
	}

	blobDir := filepath.Join(work, "blobs")
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		_ = os.RemoveAll(work)
		return nil, nil, err
	}

	a.work = work
	a.blobDir = blobDir
	a.prevTree = prev
	a.blobs = nil
	a.stepIdx = 0

	return ctx, func() { _ = os.RemoveAll(work) }, nil
}

func (a *nydusMergeApplier) Apply(ctx context.Context, change fstest.Applier) (string, func(), error) {
	a.stepIdx++

	nextTree, err := os.MkdirTemp(a.work, fmt.Sprintf("tree-%02d-", a.stepIdx))
	if err != nil {
		return "", nil, err
	}

	if err := fs.CopyDir(nextTree, a.prevTree); err != nil {
		return "", nil, err
	}

	if err := change.Apply(nextTree); err != nil {
		return "", nil, err
	}

	var diff bytes.Buffer
	if err := archive.WriteDiff(ctx, &diff, a.prevTree, nextTree); err != nil {
		return "", nil, err
	}

	tarBytes := diff.Bytes()
	if a.stripUnchangedParents && a.stepIdx > 1 {
		tarBytes, err = a.stripUnchangedParentDirs(tarBytes, nextTree)
		if err != nil {
			return "", nil, err
		}
	}
	if a.useFUSE {
		// containerd/continuity's CheckDirectoryEqual fails if listxattr returns
		// EOPNOTSUPP (which nydus-fuse does for no_xattr images). Matching
		// nydusLayerApplier below, tag the first non-whiteout entry so merged
		// FUSE mounts keep xattrs enabled.
		tarBytes, err = tagFirstEntryXattr(tarBytes)
		if err != nil {
			return "", nil, err
		}
	}

	var blob string
	root, release, err := runStep(a.t, func(step testing.TB) string {
		layout := fixture.MustLayout(step, "tar-erofs-lz4")
		layerBoot := filepath.Join(a.work, fmt.Sprintf("layer-%02d.boot", a.stepIdx))
		blob, _ = fixture.BuildTar(step, a.blobDir, layerBoot, bytes.NewReader(tarBytes), layout)
		blobs := append(slices.Clone(a.blobs), blob)

		boot := layerBoot
		if len(blobs) > 1 {
			boot = filepath.Join(a.work, fmt.Sprintf("merged-%02d.boot", a.stepIdx))
			args := append([]string{"merge", "--bootstrap", boot}, blobs...)
			env.Run(step, env.Nydus(step), args...)
		}

		if a.useFUSE {
			img := fixture.Image{Bootstrap: boot, BlobDir: a.blobDir, Blobs: blobs}

			return mount.Mount(step, mount.FUSE{}, img, mount.Options{}).Root
		}

		mnt := filepath.Join(step.TempDir(), "mnt")
		mount.EROFS(step, mnt, boot, blobs)

		return mnt
	})
	if err != nil {
		return "", nil, err
	}

	a.blobs = append(a.blobs, blob)
	a.prevTree = nextTree

	return root, release, nil
}

func (a *nydusMergeApplier) stripUnchangedParentDirs(data []byte, nextTree string) ([]byte, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		if hdr.Typeflag == tar.TypeDir {
			clean := filepath.Clean(hdr.Name)
			if clean != "." && clean != "/" {
				pInfo, pErr := os.Lstat(filepath.Join(a.prevTree, clean))
				nInfo, nErr := os.Lstat(filepath.Join(nextTree, clean))
				if pErr == nil && nErr == nil && pInfo.IsDir() && nInfo.IsDir() &&
					pInfo.Mode().Perm() == nInfo.Mode().Perm() &&
					pInfo.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == nInfo.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) {
					continue
				}
			}
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

func tagFirstEntryXattr(data []byte) ([]byte, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	tagged := false

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		clean := filepath.Clean(hdr.Name)
		base := filepath.Base(clean)
		if !tagged && clean != "." && clean != "/" && !strings.HasPrefix(base, ".wh.") && hdr.Typeflag != tar.TypeLink {
			hdr.Format = tar.FormatPAX
			if hdr.PAXRecords == nil {
				hdr.PAXRecords = map[string]string{}
			}

			hdr.PAXRecords["SCHILY.xattr.user.e2e"] = "1"
			tagged = true
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return nil, err
	}

	return out.Bytes(), nil
}

type nydusLayerApplier struct {
	t    *testing.T
	tree string
}

func (a *nydusLayerApplier) TestContext(ctx context.Context) (context.Context, func(), error) {
	tree, err := os.MkdirTemp("", "fssuite-tree-")
	if err != nil {
		return nil, nil, err
	}

	a.tree = tree

	return ctx, func() { _ = os.RemoveAll(tree) }, nil
}

func (a *nydusLayerApplier) Apply(ctx context.Context, change fstest.Applier) (string, func(), error) {
	if err := change.Apply(a.tree); err != nil {
		return "", nil, err
	}

	var diff bytes.Buffer
	if err := archive.WriteDiff(ctx, &diff, "", a.tree); err != nil {
		return "", nil, err
	}

	var layer bytes.Buffer
	tr, tw := tar.NewReader(&diff), tar.NewWriter(&layer)

	for first := true; ; first = false {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, err
		}

		if first {
			hdr.Format = tar.FormatPAX
			if hdr.PAXRecords == nil {
				hdr.PAXRecords = map[string]string{}
			}

			hdr.PAXRecords["SCHILY.xattr.user.e2e"] = "1"
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return "", nil, err
		}
		if _, err := io.Copy(tw, tr); err != nil {
			return "", nil, err
		}
	}

	if err := tw.Close(); err != nil {
		return "", nil, err
	}

	return runStep(a.t, func(step testing.TB) string {
		img, err := fixture.PackTar(step, &layer, step.TempDir(), tarLayout{}.compressor, tarLayout{}.chunkSize)
		if err != nil {
			step.Fatal(err)
		}

		return mount.Mount(step, mount.FUSE{}, img, mount.Options{Mode: mount.Blob}).Root
	})
}

func runStep(t *testing.T, fn func(step testing.TB) string) (string, func(), error) {
	step := &stepTB{TB: t}
	var root string
	done := make(chan struct{})

	go func() {
		defer close(done)
		root = fn(step)
	}()

	<-done

	if step.Failed() {
		err := step.err()
		step.release()

		return "", nil, err
	}

	return root, step.release, nil
}

type stepTB struct {
	testing.TB
	mu       sync.Mutex
	failed   bool
	errs     []string
	cleanups []func()
}

func (s *stepTB) Errorf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = true
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
}

func (s *stepTB) Error(args ...any) {
	s.Errorf("%s", fmt.Sprint(args...))
}

func (s *stepTB) Fatal(args ...any) {
	s.Fatalf("%s", fmt.Sprint(args...))
}

func (s *stepTB) Skip(args ...any) {
	s.Fatal(args...)
}

func (s *stepTB) Skipf(format string, args ...any) {
	s.Fatalf(format, args...)
}

func (s *stepTB) Fatalf(format string, args ...any) {
	s.Errorf(format, args...)
	s.FailNow()
}

func (s *stepTB) FailNow() {
	s.mu.Lock()
	s.failed = true
	s.mu.Unlock()
	runtime.Goexit()
}

func (s *stepTB) Failed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.failed
}

func (s *stepTB) Cleanup(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanups = append(s.cleanups, fn)
}

func (s *stepTB) err() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return errors.New(strings.Join(s.errs, "\n"))
}

func (s *stepTB) release() {
	s.mu.Lock()
	cleanups := slices.Clone(s.cleanups)
	s.cleanups = nil

	s.mu.Unlock()

	for _, fn := range slices.Backward(cleanups) {
		fn()
	}
}
