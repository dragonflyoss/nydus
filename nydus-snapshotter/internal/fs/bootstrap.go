/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	continuityfs "github.com/containerd/continuity/fs"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/gc"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
)

const (
	// bootstrapFile is the bootstrap in the bootstrap layer's image dir.
	bootstrapFile = "image.boot"

	// maxBlobs is the most blobs a bootstrap references: EROFS counts extra
	// devices in a u16, refer to nydus-format/src/erofs/superblock.rs.
	maxBlobs = 65535
)

// BootstrapBlobs returns the IDs of the blobs referenced by the bootstrap layer
// unpacked into fsDir, named by the blob metas the layer ships.
func BootstrapBlobs(fsDir string) ([]string, error) {
	return (&bootstrapLayer{fsDir: fsDir}).blobs()
}

// bootstrapLayer is an unpacked nydus bootstrap layer: image/image.boot and
// image/<blob>.blob.meta for every blob the image references. Its content is
// untrusted layer content: paths resolve within the layer and only regular
// files are used.
type bootstrapLayer struct {
	// fsDir is the snapshot's fs dir the layer is unpacked into.
	fsDir string
}

// blobs returns the IDs of the blobs the bootstrap references, named by the
// blob metas the layer ships.
func (b *bootstrapLayer) blobs() ([]string, error) {
	dir, err := b.imageDir()
	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read image dir %s: %w", dir, err)
	}

	// Blob IDs name cache files, so only sha256 hex names count, as
	// containerd's content store validates a digest before building a path.
	var blobs []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}

		blob, ok := strings.CutSuffix(entry.Name(), gc.BlobMetaSuffix)
		if !ok {
			continue
		}

		if digest.NewDigestFromEncoded(digest.SHA256, blob).Validate() != nil {
			continue
		}

		if len(blobs) == maxBlobs {
			return nil, fmt.Errorf("image dir %s holds over %d blob metas: %w", dir, maxBlobs, errdefs.ErrInvalidArgument)
		}

		blobs = append(blobs, blob)
	}

	return blobs, nil
}

// describeImage fills the image's part of a daemon's record: the reference,
// the blobs the layer names, and now as the creation time.
func (b *bootstrapLayer) describeImage(record *store.Daemon, ref *registry.Reference) error {
	blobs, err := b.blobs()
	if err != nil {
		return err
	}

	record.ImageRef = ref.Name
	record.Blobs = blobs
	record.CreatedAt = time.Now()

	return nil
}

// linkBootstrap links the bootstrap to dst, replacing an existing one, so a
// daemon keeps its bootstrap when the snapshot holding it is removed.
func (b *bootstrapLayer) linkBootstrap(dst string) error {
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", dst, err)
	}

	dir, err := b.imageDir()
	if err != nil {
		return err
	}

	return b.linkFile(filepath.Join(dir, bootstrapFile), dst)
}

// bootstrapPath returns the path of the bootstrap file within the layer.
func (b *bootstrapLayer) bootstrapPath() (string, error) {
	dir, err := b.imageDir()
	if err != nil {
		return "", err
	}

	// A symlink in the layer would hand the process whatever it names.
	path := filepath.Join(dir, bootstrapFile)
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file: %w", path, errdefs.ErrInvalidArgument)
	}

	return path, nil
}

// seedCache links the blob metas into the cache, as nydusify mount does, so a
// daemon need not fetch them. An existing meta is kept.
func (b *bootstrapLayer) seedCache(cacheDir string, blobs []string) error {
	if len(blobs) == 0 {
		return nil
	}

	dir, err := b.imageDir()
	if err != nil {
		return err
	}

	for _, blob := range blobs {
		name := blob + gc.BlobMetaSuffix
		if err := b.linkFile(filepath.Join(dir, name), filepath.Join(cacheDir, name)); err != nil {
			return err
		}
	}

	return nil
}

// imageDir returns the layer's image dir, resolved within the fs dir.
func (b *bootstrapLayer) imageDir() (string, error) {
	dir, err := continuityfs.RootPath(b.fsDir, "image")
	if err != nil {
		return "", fmt.Errorf("resolve image dir in %s: %w", b.fsDir, err)
	}

	return dir, nil
}

// linkFile hard links a regular layer file to dst, keeping an existing dst, and
// copies across mounts (EXDEV), refer to nydusify/internal/nydusfs/extract.go.
func (b *bootstrapLayer) linkFile(src, dst string) error {
	// A link would hand the daemon whatever a symlink in the layer names.
	info, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("stat %s: %w", src, err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: %w", src, errdefs.ErrInvalidArgument)
	}

	if err := os.Link(src, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}

		if errors.Is(err, syscall.EXDEV) {
			return b.copyFile(src, dst)
		}

		return fmt.Errorf("link %s to %s: %w", src, dst, err)
	}

	return nil
}

// copyFile copies src to dst through a temporary file renamed into place,
// streaming a bootstrap that may be hundreds of MB.
func (b *bootstrapLayer) copyFile(src, dst string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer srcFile.Close()

	// A temporary file is named as nydus names a blob meta it downloads, so
	// cache GC sweeps one a crash left in the cache.
	tmpFile, err := os.CreateTemp(filepath.Dir(dst), gc.TempMetaPrefix+"*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", dst, err)
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	if _, err := io.Copy(tmpFile, srcFile); err != nil {
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}

	if err := tmpFile.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpFile.Name(), err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmpFile.Name(), err)
	}

	if err := os.Rename(tmpFile.Name(), dst); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpFile.Name(), dst, err)
	}

	return nil
}
