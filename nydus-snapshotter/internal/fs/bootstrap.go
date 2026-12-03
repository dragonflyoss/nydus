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

	continuityfs "github.com/containerd/continuity/fs"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

const (
	// bootstrapFile is the bootstrap in the bootstrap layer's image dir.
	bootstrapFile = "image.boot"
)

// BootstrapLayer is an unpacked nydus bootstrap layer under a snapshot's fs
// dir, refer to the Paths section of docs/snapshotter.md. Its content is
// untrusted layer content: paths resolve within the layer and only regular
// files are used.
//
//	<root_dir>/snapshots/<id>/fs/          snapshotFSDir (Image.SnapshotFSDir)
//	└── image/                             BootstrapLayer.snapshotImageDir
//	    ├── image.boot                     ─▶ linked to nydusd/<chainID>/image.boot
//	    └── <blob>.blob.meta               ─▶ linked to cache/<blob>.blob.meta
type BootstrapLayer struct {
	// snapshotImageDir is the layer's image dir, resolved within the
	// snapshot's fs dir.
	snapshotImageDir string
}

// NewBootstrapLayer resolves the image dir of the bootstrap layer unpacked
// into snapshotFSDir and verifies that its bootstrap file is a regular file.
func NewBootstrapLayer(snapshotFSDir string) (*BootstrapLayer, error) {
	dir, err := continuityfs.RootPath(snapshotFSDir, "image")
	if err != nil {
		return nil, fmt.Errorf("resolve image dir in %s: %w", snapshotFSDir, err)
	}

	// A symlink in the layer would hand a daemon or preheat whatever it names.
	path := filepath.Join(dir, bootstrapFile)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file: %w", path, errdefs.ErrInvalidArgument)
	}

	return &BootstrapLayer{snapshotImageDir: dir}, nil
}

// Blobs returns the IDs of the blobs the bootstrap references, named by the
// blob metas the layer ships.
func (b *BootstrapLayer) Blobs() ([]string, error) {
	entries, err := os.ReadDir(b.snapshotImageDir)
	if err != nil {
		return nil, fmt.Errorf("read image dir %s: %w", b.snapshotImageDir, err)
	}

	// Blob IDs name cache files, so only sha256 hex names count, as
	// containerd's content store validates a digest before building a path.
	var blobs []string
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}

		blob, ok := strings.CutSuffix(entry.Name(), config.CacheBlobMetaSuffix)
		if !ok {
			continue
		}

		if digest.NewDigestFromEncoded(digest.SHA256, blob).Validate() != nil {
			continue
		}

		blobs = append(blobs, blob)
	}

	return blobs, nil
}

// snapshotBootstrapPath returns the path of the bootstrap file within the
// snapshot's image dir.
func (b *BootstrapLayer) snapshotBootstrapPath() string {
	return filepath.Join(b.snapshotImageDir, bootstrapFile)
}

// linkDaemonBootstrap links the bootstrap from the snapshot to
// daemonBootstrapPath, replacing an existing one, so a daemon keeps its
// bootstrap when the snapshot holding it is removed.
func (b *BootstrapLayer) linkDaemonBootstrap(daemonBootstrapPath string) error {
	if err := os.Remove(daemonBootstrapPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", daemonBootstrapPath, err)
	}

	return b.linkFile(b.snapshotBootstrapPath(), daemonBootstrapPath)
}

// linkCacheBlobMetas links the blob metas from the snapshot into cacheDir, as
// nydusify mount does, so a daemon need not fetch them. An existing meta is
// kept.
func (b *BootstrapLayer) linkCacheBlobMetas(cacheDir string, blobs []string) error {
	for _, blob := range blobs {
		name := blob + config.CacheBlobMetaSuffix
		if err := b.linkFile(filepath.Join(b.snapshotImageDir, name), filepath.Join(cacheDir, name)); err != nil {
			return err
		}
	}

	return nil
}

// linkFile hard links a regular layer file to dst, keeping an existing dst, and
// copies across mounts (EXDEV), refer to nydusify/internal/nydusfs/extract.go.
func (b *BootstrapLayer) linkFile(src, dst string) error {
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
func (b *BootstrapLayer) copyFile(src, dst string) (err error) {
	srcFile, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer srcFile.Close()

	// A temporary file is named as nydus names a blob meta it downloads, so
	// cache GC sweeps one a crash left in the cache.
	tmpFile, err := os.CreateTemp(filepath.Dir(dst), config.CacheTempMetaPrefix+"*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", dst, err)
	}

	tmpPath := tmpFile.Name()
	defer func() {
		if err != nil {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmpFile, srcFile); err != nil {
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}

	if err := tmpFile.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod %s: %w", tmpPath, err)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", tmpPath, err)
	}

	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmpPath, err)
	}

	if err := os.Rename(tmpPath, dst); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmpPath, dst, err)
	}

	return nil
}
