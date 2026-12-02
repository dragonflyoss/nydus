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
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// BlobDataSuffix names a blob's sparse decoded data.
	BlobDataSuffix = ".blob.data"

	// BlobMetaSuffix names a blob's chunk table, in the cache and in the
	// image dir of a bootstrap layer.
	BlobMetaSuffix = ".blob.meta"

	// GroupMapSuffix names a blob's chunk group bitmap.
	GroupMapSuffix = ".group.map"

	// PrefetchLockSuffix names the lock a daemon holds while prefetching a
	// blob.
	PrefetchLockSuffix = ".prefetch.lock"

	// TempMetaPrefix prefixes the temporary file of a blob meta being written
	// into the cache, which GC sweeps once a crash left it behind.
	TempMetaPrefix = ".blob-meta-"
)

const (
	// blockSize is the unit of stat's block count.
	blockSize = 512
)

// blobSuffixes are the cache files of one blob.
var blobSuffixes = []string{BlobDataSuffix, BlobMetaSuffix, GroupMapSuffix, PrefetchLockSuffix}

// blob is one blob's cache files.
type blob struct {
	// id is the blob ID.
	id string

	// files are the blob's cache files.
	files []string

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
// bootstrap layer, frees nothing.
func (b *blob) addFile(path string, info os.FileInfo) {
	b.files = append(b.files, path)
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

// tryLockPrefetch tries to take the blob's prefetch lock without blocking, so
// no daemon prefetches it while it is evicted. It returns nil and true when no
// lock file exists, or false when a daemon holds the lock.
func (b *blob) tryLockPrefetch(dir string) (*os.File, bool, error) {
	file, err := os.Open(filepath.Join(dir, b.id+PrefetchLockSuffix))
	if errors.Is(err, os.ErrNotExist) {
		return nil, true, nil
	}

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

	return file, true, nil
}
