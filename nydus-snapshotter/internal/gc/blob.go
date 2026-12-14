/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package gc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

// blobSuffixes are the cache files of one blob in eviction order: group map
// before data and meta so readiness bits vanish first, and GC lock last while
// its descriptor is still held.
var blobSuffixes = []string{
	config.CacheGroupMapSuffix,
	config.CacheBlobDataSuffix,
	config.CacheBlobMetaSuffix,
	config.CachePrefetchLockSuffix,
	config.CacheGCLockSuffix,
}

// blobIDFromFilename returns the ID of the blob a cache filename belongs to,
// false for a file of no blob.
func blobIDFromFilename(filename string) (string, bool) {
	for _, suffix := range blobSuffixes {
		if id, ok := strings.CutSuffix(filename, suffix); ok && id != "" {
			return id, true
		}
	}

	return "", false
}

// blob is one blob's cache files.
type blob struct {
	// id is the blob ID.
	id string

	// size is the disk space evicting the files frees.
	size uint64

	// modTime is the latest file modification across the blob's cache files.
	modTime time.Time
}

// addFile adds a cache file to the blob. Its allocated blocks count, since data
// files are sparse; a file linked elsewhere, a blob meta shared with its
// Nydus Bootstrap Layer, frees nothing.
func (b *blob) addFile(info os.FileInfo) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if stat.Nlink <= 1 {
			b.size += uint64(stat.Blocks) * 512
		}
	} else {
		b.size += uint64(info.Size())
	}

	if info.ModTime().After(b.modTime) {
		b.modTime = info.ModTime()
	}
}

// isLocked probes whether any process holds a shared lock on the blob's GC lock
// file without creating the file if absent.
func (b *blob) isLocked(dir string) bool {
	lockPath := filepath.Join(dir, b.id+config.CacheGCLockSuffix)
	file, err := os.OpenFile(lockPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	defer file.Close()

	return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil
}

// evict acquires an exclusive non-blocking lock on the blob's GC lock file
// (creating it if absent and verifying the locked inode is still linked at its
// path, refer to make_lock_file in
// https://github.com/systemd/systemd/blob/v255/src/basic/lockfile-util.c),
// rechecks an existing lock's mtime against minEvictAge, and unlinks every
// cache file of the blob with the GC lock last while its fd is still held.
//
//	open /var/lib/nydus-snapshotter/cache/<blob>.gc.lock (O_NOFOLLOW)
//	  ├─ flock(LOCK_EX | LOCK_NB) ──▶ EWOULDBLOCK       ──▶ skip (daemon active)
//	  ├─ SameFile(fstat, lstat)   ──▶ mismatch / ENOENT ──▶ skip (unlinked concurrently)
//	  ├─ existed && age < 10m     ──▶ true              ──▶ skip (recently refreshed)
//	  └─ unlink .group.map ─▶ .blob.data ─▶ .blob.meta ─▶ .prefetch.lock ─▶ .gc.lock
//
// It reports whether the blob was evicted; a blob that is locked, younger than
// minEvictAge, or raced by a concurrent lock returns (false, nil).
func (b *blob) evict(dir string) (bool, error) {
	lockPath := filepath.Join(dir, b.id+config.CacheGCLockSuffix)
	existed := true
	file, err := os.OpenFile(lockPath, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		existed = false
		file, err = os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if errors.Is(err, os.ErrExist) {
			// A daemon or startup created the lock file concurrently.
			return false, nil
		}
	}

	if err != nil {
		return false, err
	}
	defer file.Close()

	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return false, nil
		}

		return false, err
	}

	// Verify the locked inode is still linked at lockPath, guarding against a
	// concurrent unlink between open and flock.
	lockedInfo, err := file.Stat()
	if err != nil {
		return false, err
	}

	pathInfo, err := os.Lstat(lockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}

		return false, err
	}

	if !os.SameFile(lockedInfo, pathInfo) {
		return false, nil
	}

	// A starting or exiting daemon refreshes .gc.lock while holding LOCK_SH;
	// recheck it under LOCK_EX before unlinking.
	if existed && time.Since(lockedInfo.ModTime()) < minEvictAge {
		return false, nil
	}

	for _, suffix := range blobSuffixes {
		if err := os.Remove(filepath.Join(dir, b.id+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}

	return true, nil
}
