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

const (
	// blockSize is the unit of stat's block count.
	blockSize = 512
)

// blobSuffixes are the cache files of one blob in eviction order: group map
// before data and meta so readiness bits vanish first, and prefetch lock last
// while its descriptor is still held.
var blobSuffixes = []string{
	config.CacheGroupMapSuffix,
	config.CacheBlobDataSuffix,
	config.CacheBlobMetaSuffix,
	config.CachePrefetchLockSuffix,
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

	// modTime is the latest file modification.
	modTime time.Time

	// accessTime is when a daemon referencing the blob last started or
	// stopped, modTime for a blob without a recorded time.
	accessTime time.Time
}

// addFile adds a cache file to the blob. Its allocated blocks count, since data
// files are sparse; a file linked elsewhere, a blob meta shared with its
// Nydus Bootstrap Layer, frees nothing.
func (b *blob) addFile(info os.FileInfo) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if stat.Nlink <= 1 {
			b.size += uint64(stat.Blocks) * blockSize
		}
	} else {
		b.size += uint64(info.Size())
	}

	if info.ModTime().After(b.modTime) {
		b.modTime = info.ModTime()
	}
}

// tryLockPrefetch acquires the blob's prefetch lock without blocking, creating
// the lock file if absent and verifying the locked inode is still linked at its
// path, so no process prefetches the blob while it is evicted, refer to
// make_lock_file in https://github.com/systemd/systemd/blob/v255/src/basic/lockfile-util.c.
func (b *blob) tryLockPrefetch(dir string) (*os.File, bool, error) {
	lockPath := filepath.Join(dir, b.id+config.CachePrefetchLockSuffix)
	file, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false, err
	}

	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, false, nil
		}

		return nil, false, err
	}

	// Verify the locked inode is still linked at lockPath, guarding against a
	// concurrent unlink between open and flock.
	lockedInfo, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, false, err
	}

	pathInfo, err := os.Lstat(lockPath)
	if err != nil {
		file.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}

		return nil, false, err
	}

	if !os.SameFile(lockedInfo, pathInfo) {
		file.Close()
		return nil, false, nil
	}

	return file, true, nil
}
