/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	continuityfs "github.com/containerd/continuity/fs"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/atomicfile"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

const (
	// bootstrapFile is the bootstrap in the bootstrap layer's image dir.
	bootstrapFile = "image.boot"
)

// BootstrapLayer is an unpacked nydus bootstrap layer under a snapshot's fs
// dir, refer to the Paths section of docs/design/snapshotter.md. Its content is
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

// linkBootstrapTo links the bootstrap from the snapshot to dst, replacing an
// existing one, so a daemon keeps its bootstrap when the snapshot holding it
// is removed.
func (b *BootstrapLayer) linkBootstrapTo(dst string) error {
	if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", dst, err)
	}

	return b.linkFile(b.snapshotBootstrapPath(), dst)
}

// prepareBlobMetas installs every blob's .blob.meta from the bootstrap
// snapshot into cacheDir before starting a nydus fuse or preheat process. Each
// blob is prepared under a short shared flock on its .gc.lock so concurrent
// cache GC cannot evict the blob while its metadata is being linked, and
// .gc.lock mtime is refreshed to protect the startup window before the nydus
// process acquires its own LOCK_SH.
//
//	for each blob in Blobs():
//	  [1] lock   open(<cache_dir>/<blob>.gc.lock) ─▶ flock(LOCK_SH) ─▶ verify inode
//	  [2] link   <snapshot>/fs/image/<blob>.blob.meta ─▶ <cache_dir>/<blob>.blob.meta (keep existing)
//	  [3] touch  refresh mtime of .gc.lock (GC minEvictAge grace window)
//	  [4] unlock close .gc.lock fd
func (b *BootstrapLayer) prepareBlobMetas(cacheDir string) error {
	blobs, err := b.Blobs()
	if err != nil {
		return err
	}

	for _, blob := range blobs {
		if err := b.prepareBlobMeta(cacheDir, blob); err != nil {
			return err
		}
	}

	return nil
}

// prepareBlobMeta acquires LOCK_SH on <cacheDir>/<blob>.gc.lock, hard-links
// <blob>.blob.meta from the snapshot into cacheDir (keeping any existing
// cached copy), refreshes .gc.lock mtime to guard against concurrent GC
// eviction before nydus starts, and releases the lock.
func (b *BootstrapLayer) prepareBlobMeta(cacheDir, blob string) error {
	lockPath := filepath.Join(cacheDir, blob+config.CacheGCLockSuffix)
	lockFile, err := b.acquireSharedLock(lockPath)
	if err != nil {
		return err
	}
	defer lockFile.Close()

	metaName := blob + config.CacheBlobMetaSuffix
	if err := b.linkFile(filepath.Join(b.snapshotImageDir, metaName), filepath.Join(cacheDir, metaName)); err != nil {
		return err
	}

	now := time.Now()
	if err := os.Chtimes(lockPath, now, now); err != nil {
		return fmt.Errorf("touch %s: %w", lockPath, err)
	}

	return nil
}

// acquireSharedLock opens lockPath with O_NOFOLLOW, acquires a blocking LOCK_SH,
// and reopens if a concurrent GC eviction unlinked it before the lock landed,
// following systemd's lock-util.c pattern.
func (b *BootstrapLayer) acquireSharedLock(lockPath string) (*os.File, error) {
	for {
		file, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open gc lock %s: %w", lockPath, err)
		}

		for {
			err = unix.Flock(int(file.Fd()), unix.LOCK_SH)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}

		if err != nil {
			// Best-effort close on error path; flock error is returned.
			_ = file.Close()
			return nil, fmt.Errorf("lock gc lock %s: %w", lockPath, err)
		}

		lockedInfo, err := file.Stat()
		if err != nil {
			// Best-effort close on error path; stat error is returned.
			_ = file.Close()
			return nil, fmt.Errorf("stat gc lock %s: %w", lockPath, err)
		}

		pathInfo, err := os.Lstat(lockPath)
		if err != nil {
			// Best-effort close before retry or returning lstat error.
			_ = file.Close()
			if errors.Is(err, os.ErrNotExist) {
				continue
			}

			return nil, fmt.Errorf("lstat gc lock %s: %w", lockPath, err)
		}

		if os.SameFile(lockedInfo, pathInfo) {
			return file, nil
		}

		// Reopen when a concurrent eviction replaced the inode.
		_ = file.Close()
	}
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
func (b *BootstrapLayer) copyFile(src, dst string) error {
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

	return atomicfile.Copy(dst, srcFile, tmpFile, 0o644)
}
