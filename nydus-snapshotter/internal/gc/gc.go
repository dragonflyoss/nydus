/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

// Package gc garbage collects the blob cache shared by nydus daemons, by
// orphan status, TTL, and disk usage thresholds.
package gc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/containerd/log"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
)

const (
	// minEvictAge is the minimum age a file must reach before GC can remove
	// it, protecting files written by a starting daemon or a racing pull.
	minEvictAge = 10 * time.Minute

	// evictBatchSize is how many blobs a round unlinks under the lock at
	// once, so a starting daemon waits for one batch at most, never for a
	// whole round.
	evictBatchSize = 64

	// recheckTimeout bounds asking for the running blobs under the lock, so a
	// starting daemon never waits for a hung answer either.
	recheckTimeout = 5 * time.Second
)

// BlobsFunc returns a set of blob IDs.
type BlobsFunc func(ctx context.Context) (map[string]struct{}, error)

// GC evicts blobs from the shared cache.
type GC interface {
	// Run runs a round every interval until ctx is done.
	Run(ctx context.Context)
}

// eviction pairs a blob chosen for eviction with the reason label.
type eviction struct {
	// blob is the blob to evict.
	blob *blob

	// reason is the eviction reason label.
	reason string
}

// gc is the blob cache GC.
type gc struct {
	// cfg is the GC config.
	cfg config.GCConfig

	// dir is the cache directory.
	dir string

	// store holds the blobs, which tell when each was last used.
	store store.Store

	// running returns the blobs running daemons reference.
	running BlobsFunc

	// committed returns the blobs committed bootstraps reference.
	committed BlobsFunc

	// lock is held by a round only to recheck and unlink a batch; starting
	// daemons hold its read side, so no round evicts a blob a daemon is about
	// to use.
	lock sync.Locker
}

// New returns the GC of the blob cache of cfg. running and committed tell
// the blobs that daemons and committed bootstraps reference.
func New(cfg *config.Config, store store.Store, lock sync.Locker, running, committed BlobsFunc) GC {
	return &gc{
		cfg:       cfg.GC,
		dir:       cfg.CacheDir(),
		store:     store,
		running:   running,
		committed: committed,
		lock:      lock,
	}
}

// Run runs a round every interval until ctx is done.
func (g *gc) Run(ctx context.Context) {
	ticker := time.NewTicker(g.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		// Bound a round by the interval.
		evictCtx, cancel := context.WithTimeout(ctx, g.cfg.Interval)
		if err := g.evict(evictCtx); err != nil && ctx.Err() == nil {
			log.G(ctx).WithError(err).Error("cache gc")
		}

		cancel()
	}
}

// evict runs one GC round.
//
//	[1] collect live blob references & scan cache dir
//	    running(ctx)   ─▶ blobs of running daemons
//	    committed(ctx) ─▶ blobs of committed bootstrap snapshots
//	    scan(ctx)      ─▶ readdir <cache_dir>, sweep stale .blob-meta-*.tmp
//
//	[2] select eviction targets (skipping running & age < minEvictAge)
//	    selectEvictions ─▶ orphan ─▶ TTL expired ─▶ LRU until disk <= low threshold
//
//	[3] evict in batches under the write lock (blocks starting daemons)
//	    evictBatch           ─▶ recheck running ─▶ remove <cache_dir>/<blob>.{blob.meta,blob.data,group.map,prefetch.lock}
//	    <root_dir>/nydusd.db ◀─ DeleteBlobs (IDs evicted by the batch)
func (g *gc) evict(ctx context.Context) error {
	// Load referenced blobs before touching the cache directory.
	running, err := g.running(ctx)
	if err != nil {
		return err
	}

	committed, err := g.committed(ctx)
	if err != nil {
		return err
	}

	// Scan cached blobs and sweep stale temporary files.
	blobs, err := g.scan(ctx)
	if err != nil {
		return err
	}

	// Select blobs to evict by orphan, TTL, and disk usage thresholds.
	evictions, err := g.selectEvictions(ctx, blobs, running, committed)
	if err != nil {
		return err
	}

	if len(evictions) == 0 {
		return nil
	}

	// Evict in batches.
	for batch := range slices.Chunk(evictions, evictBatchSize) {
		if err := g.evictBatch(ctx, batch); err != nil {
			return err
		}
	}

	return nil
}

// scan groups the cache files by blob, attaches their last access time from
// the store, and removes stale temporary files.
//
//	[1] read cache dir & blob timestamps
//	    readdir <cache_dir> & ListBlobs (<root_dir>/nydusd.db)
//
//	[2] sweep stale temp files & group blob files by sha256 ID
//	    .blob-meta-*.tmp (age > minEvictAge) ─▶ remove
//	    <blob>.{blob.meta,blob.data,group.map,prefetch.lock} ─▶ blobsByID[<blob>]
//
//	[3] attach access time (store UpdatedAt, fallback to mtime) & sort by ID
func (g *gc) scan(ctx context.Context) ([]*blob, error) {
	entries, err := os.ReadDir(g.dir)
	if err != nil {
		return nil, fmt.Errorf("read cache dir %q: %w", g.dir, err)
	}

	storedBlobs, err := g.store.ListBlobs()
	if err != nil {
		return nil, err
	}

	updatedAtByID := make(map[string]time.Time, len(storedBlobs))
	for _, storedBlob := range storedBlobs {
		updatedAtByID[storedBlob.ID] = storedBlob.UpdatedAt
	}

	// Group cache files by blob ID and clean up stale temporary files.
	now := time.Now()
	blobsByID := map[string]*blob{}
	for _, entry := range entries {
		path := filepath.Join(g.dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}

		if strings.HasPrefix(entry.Name(), config.CacheTempMetaPrefix) {
			if now.Sub(info.ModTime()) > minEvictAge {
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					log.G(ctx).WithError(err).WithField("path", path).Warn("remove stale temporary file")
				}
			}

			continue
		}

		id, ok := blobIDFromFilename(entry.Name())
		if !ok {
			continue
		}

		if _, ok := blobsByID[id]; !ok {
			blobsByID[id] = &blob{id: id}
		}

		blobsByID[id].addFile(info)
	}

	// Fill each blob's accessTime and sort by ID for deterministic ordering.
	blobs := make([]*blob, 0, len(blobsByID))
	for _, blob := range blobsByID {
		blob.accessTime = blob.modTime
		if t, ok := updatedAtByID[blob.id]; ok {
			blob.accessTime = t
		}

		blobs = append(blobs, blob)
	}

	slices.SortFunc(blobs, func(a, b *blob) int {
		return cmp.Compare(a.id, b.id)
	})

	return blobs, nil
}

// selectEvictions picks blobs to evict in three passes:
//  1. Orphan blobs not referenced by any committed bootstrap.
//  2. Expired blobs past BlobTTL.
//  3. Least recently used blobs when disk usage exceeds the high threshold.
//
// Blobs in use by running daemons or newer than minEvictAge are skipped.
func (g *gc) selectEvictions(ctx context.Context, blobs []*blob, running, committed map[string]struct{}) ([]eviction, error) {
	var (
		now        = time.Now()
		evictions  []eviction
		candidates []*blob
		cacheSize  uint64
		evictSize  uint64
	)

	// Collect orphans, TTL-expired blobs, and remaining LRU candidates.
	for _, blob := range blobs {
		cacheSize += blob.size
		if _, ok := running[blob.id]; ok {
			continue
		}

		if now.Sub(blob.modTime) < minEvictAge {
			continue
		}

		if _, ok := committed[blob.id]; !ok {
			evictions = append(evictions, eviction{blob: blob, reason: metrics.EvictionReasonOrphan})
			evictSize += blob.size
			continue
		}

		if now.Sub(blob.accessTime) > g.cfg.Policy.BlobTTL {
			evictions = append(evictions, eviction{blob: blob, reason: metrics.EvictionReasonTTL})
			evictSize += blob.size
			continue
		}

		candidates = append(candidates, blob)
	}

	// Evict least recently used blobs when disk usage exceeds the high threshold.
	usedSize, totalSize, err := g.diskUsage(cacheSize)
	if err != nil {
		return nil, err
	}

	return append(evictions, g.selectByDiskUsage(ctx, usedSize, totalSize, evictSize, candidates)...), nil
}

// selectByDiskUsage picks least recently used blobs once disk usage reaches
// the high threshold, freeing enough space to drop back to the low threshold.
func (g *gc) selectByDiskUsage(ctx context.Context, usedSize, totalSize, evictSize uint64, candidates []*blob) []eviction {
	if totalSize == 0 || usedSize*100 < totalSize*uint64(g.cfg.Policy.DiskHighThresholdPercent) {
		return nil
	}

	lowThresholdSize := totalSize * uint64(g.cfg.Policy.DiskLowThresholdPercent) / 100
	if usedSize <= lowThresholdSize || usedSize-lowThresholdSize <= evictSize {
		return nil
	}

	needEvictSize := usedSize - lowThresholdSize - evictSize
	log.G(ctx).WithFields(log.Fields{"used": usedSize, "total": totalSize, "need": needEvictSize}).Info("cache usage is over the high threshold")

	// Evict oldest accessed blobs first, breaking ties by blob ID.
	slices.SortFunc(candidates, func(a, b *blob) int {
		return cmp.Or(a.accessTime.Compare(b.accessTime), cmp.Compare(a.id, b.id))
	})

	var (
		evictions    []eviction
		selectedSize uint64
	)
	for _, blob := range candidates {
		if selectedSize >= needEvictSize {
			break
		}

		// A blob whose files are all linked elsewhere frees nothing.
		if blob.size == 0 {
			continue
		}

		evictions = append(evictions, eviction{blob: blob, reason: metrics.EvictionReasonDiskUsage})
		selectedSize += blob.size
	}

	return evictions
}

// evictBatch rechecks a batch of targets against running daemons under the
// write lock, unlinks their files and forgets their records.
func (g *gc) evictBatch(ctx context.Context, batch []eviction) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	g.lock.Lock()
	defer g.lock.Unlock()

	// Recheck running daemons because one may have started since scan.
	recheckCtx, cancel := context.WithTimeout(ctx, recheckTimeout)
	defer cancel()

	running, err := g.running(recheckCtx)
	if err != nil {
		return err
	}

	evicted := make([]string, 0, len(batch))
	for _, target := range batch {
		if _, active := running[target.blob.id]; active {
			continue
		}

		// A blob whose prefetch lock is held is in use and kept.
		logger := log.G(ctx).WithFields(log.Fields{"blob": target.blob.id, "reason": target.reason})
		lockFile, locked, err := target.blob.tryLockPrefetch(g.dir)
		if err != nil {
			logger.WithError(err).Warn("lock blob prefetch")
			continue
		}

		if !locked {
			continue
		}

		var removeErr error
		for _, suffix := range blobSuffixes {
			if err := os.Remove(filepath.Join(g.dir, target.blob.id+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
				removeErr = err
				break
			}
		}
		lockFile.Close()

		if removeErr != nil {
			logger.WithError(removeErr).Warn("evict blob")
			continue
		}

		metrics.CacheEvictedBytesCount.WithLabelValues(target.reason).Add(float64(target.blob.size))
		logger.WithField("bytes", target.blob.size).Info("evicted blob")
		evicted = append(evicted, target.blob.id)
	}

	if len(evicted) == 0 {
		return nil
	}

	// Forget the records under the lock: a daemon that starts after the batch
	// records its blobs anew, and that record must stay.
	if err := g.store.DeleteBlobs(evicted); err != nil {
		log.G(ctx).WithError(err).Warn("forget evicted blobs")
	}

	return nil
}

// diskUsage returns the used and total bytes the disk thresholds apply to.
// With disk_threshold, it is the cache's own bytes against the threshold, a
// logical quota. Without, it is the usage of the cache's filesystem.
func (g *gc) diskUsage(cacheSize uint64) (usedSize, totalSize uint64, err error) {
	if g.cfg.Policy.DiskThreshold > 0 {
		return cacheSize, uint64(g.cfg.Policy.DiskThreshold), nil
	}

	var stat unix.Statfs_t
	if err := unix.Statfs(g.dir, &stat); err != nil {
		return 0, 0, fmt.Errorf("statfs %q: %w", g.dir, err)
	}

	totalSize = stat.Blocks * uint64(stat.Bsize)
	usedSize = totalSize - min(totalSize, stat.Bavail*uint64(stat.Bsize))
	return usedSize, totalSize, nil
}
