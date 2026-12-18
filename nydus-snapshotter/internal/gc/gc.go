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
	"time"

	"github.com/containerd/log"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

const (
	// minEvictAge is the minimum age a file must reach before GC can remove
	// it, protecting files written by a starting daemon or a racing pull.
	minEvictAge = 10 * time.Minute

	// evictBatchSize is how many blobs one eviction loop processes before
	// checking ctx again.
	evictBatchSize = 64
)

// BlobsFunc returns a set of blob IDs.
type BlobsFunc func(ctx context.Context) (map[string]struct{}, error)

// eviction pairs a blob chosen for eviction with the reason label.
type eviction struct {
	// blob is the blob to evict.
	blob *blob

	// reason is the eviction reason label.
	reason string
}

// GC evicts unused blobs from the shared blob cache.
type GC struct {
	// cfg is the GC config.
	cfg config.GCConfig

	// dir is the cache directory.
	dir string

	// committed returns the blobs committed bootstraps reference.
	committed BlobsFunc
}

// New returns the GC of the blob cache of cfg. committed tells the blobs that
// committed bootstraps reference.
func New(cfg *config.Config, committed BlobsFunc) *GC {
	return &GC{
		cfg:       cfg.GC,
		dir:       cfg.CacheDir(),
		committed: committed,
	}
}

// Run runs a round every interval until ctx is done.
func (g *GC) Run(ctx context.Context) {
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

// evict runs one GC round over dir (e.g. /var/lib/nydus-snapshotter/cache).
//
// Example blob files under /var/lib/nydus-snapshotter/cache:
//
//	<blob>.group.map      chunk-group readiness bitmap (unlinked first)
//	<blob>.blob.data      sparse decompressed blob data
//	<blob>.blob.meta      blob metadata (hard-linked from snapshot)
//	<blob>.prefetch.lock  prefetch coordination lock
//	<blob>.gc.lock        shared flock held by active daemons (unlinked last)
//
//	[1] collect committed blob references & scan cache dir
//	    committed(ctx) ─▶ blobs referenced by committed bootstrap snapshots
//	    scan(ctx)      ─▶ readdir /var/lib/nydus-snapshotter/cache, sweep stale .blob-meta-*.tmp and .group-map-*.tmp
//
//	[2] select eviction targets (skipping age < 10m & locked .gc.lock)
//	    selectEvictions ─▶ orphan ─▶ TTL expired ─▶ LRU until disk <= low threshold
//
//	[3] evict in batches under per-blob exclusive .gc.lock
//	    evictBatch ─▶ blob.evict (LOCK_EX ─▶ recheck .gc.lock mtime ─▶ unlink files, .gc.lock last)
func (g *GC) evict(ctx context.Context) error {
	start := time.Now()
	metrics.CacheGCCount.Inc()
	committed, err := g.committed(ctx)
	if err != nil {
		metrics.CacheGCFailureCount.Inc()
		return err
	}

	// Scan cached blobs and sweep stale temporary files.
	blobs, err := g.scan(ctx)
	if err != nil {
		metrics.CacheGCFailureCount.Inc()
		return err
	}

	// Select blobs to evict by orphan, TTL, and disk usage thresholds.
	evictions, cacheSize, err := g.selectEvictions(ctx, blobs, committed)
	if err != nil {
		metrics.CacheGCFailureCount.Inc()
		return err
	}

	if len(evictions) == 0 {
		metrics.CacheBytesGauge.Set(float64(cacheSize))
		metrics.CacheGCDuration.Observe(float64(time.Since(start).Milliseconds()))
		return nil
	}

	// Evict in batches.
	var evictedSize uint64
	for batch := range slices.Chunk(evictions, evictBatchSize) {
		evicted, err := g.evictBatch(ctx, batch)
		evictedSize += evicted
		if err != nil {
			metrics.CacheBytesGauge.Set(float64(cacheSize - min(cacheSize, evictedSize)))
			metrics.CacheGCFailureCount.Inc()
			return err
		}
	}

	metrics.CacheBytesGauge.Set(float64(cacheSize - min(cacheSize, evictedSize)))
	metrics.CacheGCDuration.Observe(float64(time.Since(start).Milliseconds()))
	return nil
}

// scan groups the cache files by blob and removes stale temporary files.
//
//	[1] read cache dir
//	    readdir <cache_dir>
//
//	[2] sweep stale temp files & group blob files by sha256 ID
//	    .blob-meta-*.tmp / .group-map-*.tmp (age > minEvictAge) ─▶ remove
//	    <blob>.{blob.meta,blob.data,group.map,prefetch.lock,gc.lock} ─▶ blobsByID[<blob>]
//	    last use ◀─ the newest mtime of the blob's files
//
//	[3] sort by ID for deterministic ordering
func (g *GC) scan(ctx context.Context) ([]*blob, error) {
	entries, err := os.ReadDir(g.dir)
	if err != nil {
		return nil, fmt.Errorf("read cache dir %q: %w", g.dir, err)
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

		if strings.HasPrefix(entry.Name(), config.CacheTempMetaPrefix) || strings.HasPrefix(entry.Name(), config.CacheTempGroupMapPrefix) {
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

	// Sort by ID for deterministic ordering.
	blobs := make([]*blob, 0, len(blobsByID))
	for _, blob := range blobsByID {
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
// Blobs in use by running processes or newer than minEvictAge are skipped.
func (g *GC) selectEvictions(ctx context.Context, blobs []*blob, committed map[string]struct{}) ([]eviction, uint64, error) {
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
		if now.Sub(blob.modTime) < minEvictAge || blob.isLocked(g.dir) {
			continue
		}

		if _, ok := committed[blob.id]; !ok {
			evictions = append(evictions, eviction{blob: blob, reason: metrics.EvictionReasonOrphan})
			evictSize += blob.size
			continue
		}

		if now.Sub(blob.modTime) > g.cfg.Policy.BlobTTL {
			evictions = append(evictions, eviction{blob: blob, reason: metrics.EvictionReasonTTL})
			evictSize += blob.size
			continue
		}

		candidates = append(candidates, blob)
	}

	// Evict least recently used blobs when disk usage exceeds the high threshold.
	usedSize, totalSize, err := g.diskUsage(cacheSize)
	if err != nil {
		return nil, 0, err
	}

	return append(evictions, g.selectByDiskUsage(ctx, usedSize, totalSize, evictSize, candidates)...), cacheSize, nil
}

// selectByDiskUsage picks least recently used blobs once disk usage reaches
// the high threshold, freeing enough space to drop back to the low threshold.
func (g *GC) selectByDiskUsage(ctx context.Context, usedSize, totalSize, evictSize uint64, candidates []*blob) []eviction {
	if totalSize == 0 || usedSize*100 < totalSize*uint64(g.cfg.Policy.DiskHighThresholdPercent) {
		return nil
	}

	lowThresholdSize := totalSize * uint64(g.cfg.Policy.DiskLowThresholdPercent) / 100
	if usedSize <= lowThresholdSize || usedSize-lowThresholdSize <= evictSize {
		return nil
	}

	needEvictSize := usedSize - lowThresholdSize - evictSize
	log.G(ctx).WithFields(log.Fields{"used": usedSize, "total": totalSize, "need": needEvictSize}).Info("cache usage is over the high threshold")

	// Evict oldest modified blobs first, breaking ties by blob ID.
	slices.SortFunc(candidates, func(a, b *blob) int {
		return cmp.Or(a.modTime.Compare(b.modTime), cmp.Compare(a.id, b.id))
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

// evictBatch evicts each target under its exclusive GC lock, records metrics
// and returns the evicted size in bytes.
func (g *GC) evictBatch(ctx context.Context, batch []eviction) (uint64, error) {
	var evictedSize uint64
	for _, target := range batch {
		if err := ctx.Err(); err != nil {
			return evictedSize, err
		}

		logger := log.G(ctx).WithFields(log.Fields{"blob": target.blob.id, "reason": target.reason})
		evicted, err := target.blob.evict(g.dir)
		if err != nil {
			logger.WithError(err).Warn("evict blob")
			continue
		}

		if !evicted {
			continue
		}

		evictedSize += target.blob.size
		metrics.CacheEvictedBytesCount.WithLabelValues(target.reason).Add(float64(target.blob.size))
		logger.WithField("bytes", target.blob.size).Info("evicted blob")
	}

	return evictedSize, nil
}

// diskUsage returns the used and total bytes the disk thresholds apply to.
// With disk_threshold, it is the cache's own bytes against the threshold, a
// logical quota. Without, it is the usage of the cache's filesystem.
func (g *GC) diskUsage(cacheSize uint64) (usedSize, totalSize uint64, err error) {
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
