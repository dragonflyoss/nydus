/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package gc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alecthomas/units"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
)

var (
	mockNow = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

	mockOld = mockNow.Add(-time.Hour)

	mockGCConfig = config.GCConfig{
		Interval: time.Minute,
		Policy: config.GCPolicyConfig{
			BlobTTL:                  24 * time.Hour,
			DiskThreshold:            100 * units.MiB,
			DiskHighThresholdPercent: 80,
			DiskLowThresholdPercent:  60,
		},
	}
)

func TestGC_evict(t *testing.T) {
	tests := []struct {
		name      string
		files     map[string]time.Time
		locked    []string
		committed map[string]struct{}
		canceled  bool
		prepare   func(t *testing.T, g *GC)
		expect    func(t *testing.T, dir string, err error)
	}{
		{
			name:  "evict more orphans than a batch holds",
			files: mockOrphanFiles(evictBatchSize + 1),
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				entries, err := os.ReadDir(dir)
				assert.NoError(err)
				assert.Empty(entries)
			},
		},
		{
			name:     "stop a round whose context is done",
			files:    map[string]time.Time{"a.blob.data": mockOld},
			canceled: true,
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:      "evict orphan blob",
			files:     map[string]time.Time{"a.blob.data": mockOld, "a.blob.meta": mockOld, "a.group.map": mockOld, "a.gc.lock": mockOld},
			committed: map[string]struct{}{"b": {}},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, "a.blob.data"))
				assert.NoFileExists(filepath.Join(dir, "a.blob.meta"))
				assert.NoFileExists(filepath.Join(dir, "a.group.map"))
				assert.NoFileExists(filepath.Join(dir, "a.gc.lock"))
				assert.Zero(testutil.ToFloat64(metrics.CacheBytesGauge))
			},
		},
		{
			name:      "keep blob of committed image within ttl",
			files:     map[string]time.Time{"a.blob.data": mockOld},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
				assert.Positive(testutil.ToFloat64(metrics.CacheBytesGauge))
			},
		},
		{
			name:      "evict blob past ttl",
			files:     map[string]time.Time{"a.blob.data": mockNow.Add(-48 * time.Hour), "a.gc.lock": mockNow.Add(-48 * time.Hour)},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, "a.blob.data"))
				assert.NoFileExists(filepath.Join(dir, "a.gc.lock"))
			},
		},
		{
			name:      "keep blob of running daemon past ttl",
			files:     map[string]time.Time{"a.blob.data": mockNow.Add(-48 * time.Hour), "a.gc.lock": mockNow.Add(-48 * time.Hour)},
			locked:    []string{"a"},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
				assert.FileExists(filepath.Join(dir, "a.gc.lock"))
			},
		},
		{
			name:  "keep recently written orphan",
			files: map[string]time.Time{"a.blob.meta": mockNow.Add(-time.Minute)},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.meta"))
			},
		},
		{
			name:      "keep blob with a future mod time",
			files:     map[string]time.Time{"a.blob.data": mockNow.Add(24 * 365 * time.Hour)},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "remove stale temporary meta",
			files: map[string]time.Time{".blob-meta-123.tmp": mockOld, ".blob-meta-456.tmp": mockNow},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, ".blob-meta-123.tmp"))
				assert.FileExists(filepath.Join(dir, ".blob-meta-456.tmp"))
			},
		},
		{
			name:  "remove stale temporary group map",
			files: map[string]time.Time{".group-map-123.tmp": mockOld, ".group-map-456.tmp": mockNow},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, ".group-map-123.tmp"))
				assert.FileExists(filepath.Join(dir, ".group-map-456.tmp"))
			},
		},
		{
			name:  "ignore a file that is no blob",
			files: map[string]time.Time{"notes.txt": mockOld},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "notes.txt"))
			},
		},
		{
			name:  "committed blobs cannot be told",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *GC) {
				g.committed = func(context.Context) (map[string]struct{}, error) {
					return nil, errors.New("foo")
				}
			},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "cache dir cannot be read",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *GC) {
				g.dir = filepath.Join(g.dir, "missing")
			},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name: "keep an orphan whose file cannot be removed",
			prepare: func(t *testing.T, g *GC) {
				assert.NoError(t, os.MkdirAll(filepath.Join(g.dir, "a.blob.data", "child"), 0o755))
				assert.NoError(t, os.Chtimes(filepath.Join(g.dir, "a.blob.data"), mockOld, mockOld))
			},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name: "keep a stale temporary file that cannot be removed",
			prepare: func(t *testing.T, g *GC) {
				assert.NoError(t, os.MkdirAll(filepath.Join(g.dir, ".blob-meta-123.tmp", "child"), 0o755))
				assert.NoError(t, os.Chtimes(filepath.Join(g.dir, ".blob-meta-123.tmp"), mockOld, mockOld))
			},
			expect: func(t *testing.T, dir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(filepath.Join(dir, ".blob-meta-123.tmp"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				for name, mtime := range tc.files {
					path := filepath.Join(dir, name)
					assert.NoError(t, os.WriteFile(path, []byte("data"), 0o644))
					assert.NoError(t, os.Chtimes(path, mtime, mtime))
				}

				for _, id := range tc.locked {
					lockPath := filepath.Join(dir, id+config.CacheGCLockSuffix)
					f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
					if !assert.NoError(t, err) {
						t.FailNow()
					}
					t.Cleanup(func() { assert.NoError(t, f.Close()) })
					assert.NoError(t, unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB))
				}

				g := &GC{
					cfg:       mockGCConfig,
					dir:       dir,
					committed: func(context.Context) (map[string]struct{}, error) { return tc.committed, nil },
				}
				if tc.prepare != nil {
					tc.prepare(t, g)
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.canceled {
					cancel()
				}

				total := testutil.ToFloat64(metrics.CacheGCCount)
				failures := testutil.ToFloat64(metrics.CacheGCFailureCount)
				var before dto.Metric
				assert.NoError(t, metrics.CacheGCDuration.(prometheus.Metric).Write(&before))

				err := g.evict(ctx)
				tc.expect(t, dir, err)

				assert := assert.New(t)
				var after dto.Metric
				assert.NoError(metrics.CacheGCDuration.(prometheus.Metric).Write(&after))
				assert.Equal(total+1, testutil.ToFloat64(metrics.CacheGCCount))
				if err != nil {
					assert.Equal(failures+1, testutil.ToFloat64(metrics.CacheGCFailureCount))
					assert.Equal(before.GetHistogram().GetSampleCount(), after.GetHistogram().GetSampleCount())
					return
				}

				assert.Equal(failures, testutil.ToFloat64(metrics.CacheGCFailureCount))
				assert.Equal(before.GetHistogram().GetSampleCount()+1, after.GetHistogram().GetSampleCount())
			})
		})
	}
}

func TestGC_evictBatch(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, g *GC, dir string)
	}{
		{
			name: "keep blob whose gc lock is held",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.gc.lock")
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(lock, nil, 0o600))
				assert.NoError(os.WriteFile(data, []byte("data"), 0o644))
				f, err := os.Open(lock)
				assert.NoError(err)
				defer f.Close()
				assert.NoError(unix.Flock(int(f.Fd()), unix.LOCK_SH))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Zero(evicted)
				assert.FileExists(lock)
				assert.FileExists(data)
			},
		},
		{
			name: "keep blob whose gc lock was recently touched",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.gc.lock")
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(data, []byte("data"), 0o644))
				assert.NoError(os.Chtimes(data, mockOld, mockOld))
				assert.NoError(os.WriteFile(lock, nil, 0o600))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Zero(evicted)
				assert.FileExists(lock)
				assert.FileExists(data)
			},
		},
		{
			name: "evict blob whose gc lock is free and old",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.gc.lock")
				assert.NoError(os.WriteFile(lock, nil, 0o600))
				assert.NoError(os.Chtimes(lock, mockOld, mockOld))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Equal(uint64(4), evicted)
				assert.NoFileExists(lock)
			},
		},
		{
			name: "evict blob without a gc lock and remove newly created sidecars",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				groupMap := filepath.Join(dir, "a.group.map")
				assert.NoError(os.WriteFile(data, nil, 0o644))
				assert.NoError(os.WriteFile(groupMap, nil, 0o644))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Equal(uint64(4), evicted)
				assert.NoFileExists(data)
				assert.NoFileExists(groupMap)
				assert.NoFileExists(filepath.Join(dir, "a.gc.lock"))
			},
		},
		{
			name: "evict blob when held lock belongs to an unlinked inode",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.gc.lock")
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(lock, nil, 0o600))
				assert.NoError(os.WriteFile(data, nil, 0o644))
				stale, err := os.Open(lock)
				assert.NoError(err)
				defer stale.Close()
				assert.NoError(unix.Flock(int(stale.Fd()), unix.LOCK_SH))
				assert.NoError(os.Remove(lock))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Equal(uint64(4), evicted)
				assert.NoFileExists(data)
				assert.NoFileExists(lock)
			},
		},
		{
			name: "keep blob whose gc lock cannot be opened",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(data, nil, 0o644))
				g.dir = data

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Zero(evicted)
				assert.FileExists(data)
			},
		},
		{
			name: "keep blob whose file cannot be removed",
			expect: func(t *testing.T, g *GC, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.MkdirAll(filepath.Join(data, "child"), 0o755))
				assert.NoError(os.Chtimes(data, mockOld, mockOld))

				evicted, err := g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a", size: 4}, reason: metrics.EvictionReasonOrphan}})
				assert.NoError(err)
				assert.Zero(evicted)
				assert.DirExists(data)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.expect(t, &GC{cfg: mockGCConfig, dir: dir}, dir)
		})
	}
}

func TestGC_selectByDiskUsage(t *testing.T) {
	tests := []struct {
		name       string
		used       uint64
		total      uint64
		freed      uint64
		candidates []*blob
		expect     func(t *testing.T, evictions []eviction)
	}{
		{
			name:       "keep cache under the high threshold",
			used:       79,
			total:      100,
			candidates: []*blob{{id: "a", size: 10, modTime: mockOld}},
			expect: func(t *testing.T, evictions []eviction) {
				assert := assert.New(t)
				assert.Empty(evictions)
			},
		},
		{
			name:  "evict least recently used down to the low threshold",
			used:  90,
			total: 100,
			candidates: []*blob{
				{id: "recent", size: 20, modTime: mockNow.Add(-time.Minute)},
				{id: "oldest", size: 20, modTime: mockNow.Add(-3 * time.Hour)},
				{id: "older", size: 20, modTime: mockNow.Add(-2 * time.Hour)},
			},
			expect: func(t *testing.T, evictions []eviction) {
				assert := assert.New(t)
				if assert.Len(evictions, 2) {
					assert.Equal("oldest", evictions[0].blob.id)
					assert.Equal("older", evictions[1].blob.id)
				}
			},
		},
		{
			name:       "count already freed blobs",
			used:       90,
			total:      100,
			freed:      30,
			candidates: []*blob{{id: "a", size: 20, modTime: mockOld}},
			expect: func(t *testing.T, evictions []eviction) {
				assert := assert.New(t)
				assert.Empty(evictions)
			},
		},
		{
			name:  "skip a blob that frees nothing",
			used:  90,
			total: 100,
			candidates: []*blob{
				{id: "linked", modTime: mockNow.Add(-3 * time.Hour)},
				{id: "a", size: 40, modTime: mockOld},
			},
			expect: func(t *testing.T, evictions []eviction) {
				assert := assert.New(t)
				if assert.Len(evictions, 1) {
					assert.Equal("a", evictions[0].blob.id)
				}
			},
		},
		{
			name:       "never evict more than the cache holds",
			used:       99,
			total:      100,
			candidates: []*blob{{id: "a", size: 5, modTime: mockOld}},
			expect: func(t *testing.T, evictions []eviction) {
				assert := assert.New(t)
				if assert.Len(evictions, 1) {
					assert.Equal("a", evictions[0].blob.id)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &GC{cfg: mockGCConfig}
			tc.expect(t, g.selectByDiskUsage(t.Context(), tc.used, tc.total, tc.freed, tc.candidates))
		})
	}
}

func TestGC_Run(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, g *GC, blob string, failing *atomic.Bool)
	}{
		{
			name: "run a round every interval",
			expect: func(t *testing.T, g *GC, blob string, failing *atomic.Bool) {
				assert := assert.New(t)
				time.Sleep(g.cfg.Interval - time.Second)
				synctest.Wait()
				assert.FileExists(blob)

				time.Sleep(time.Second)
				synctest.Wait()
				assert.NoFileExists(blob)

				assert.NoError(os.WriteFile(blob, []byte("data"), 0o644))
				assert.NoError(os.Chtimes(blob, mockOld, mockOld))
				time.Sleep(g.cfg.Interval)
				synctest.Wait()
				assert.NoFileExists(blob)
			},
		},
		{
			name: "keep running after a round that fails",
			expect: func(t *testing.T, g *GC, blob string, failing *atomic.Bool) {
				assert := assert.New(t)
				failing.Store(true)
				time.Sleep(g.cfg.Interval)
				synctest.Wait()
				assert.FileExists(blob)

				failing.Store(false)
				time.Sleep(g.cfg.Interval)
				synctest.Wait()
				assert.NoFileExists(blob)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := config.New()
				cfg.RootDir = t.TempDir()
				cfg.GC = mockGCConfig
				assert.NoError(t, os.Mkdir(cfg.CacheDir(), 0o700))
				blob := filepath.Join(cfg.CacheDir(), "a.blob.data")
				assert.NoError(t, os.WriteFile(blob, []byte("data"), 0o644))
				assert.NoError(t, os.Chtimes(blob, mockOld, mockOld))

				failing := &atomic.Bool{}
				committed := func(context.Context) (map[string]struct{}, error) {
					if failing.Load() {
						return nil, errors.New("foo")
					}

					return map[string]struct{}{}, nil
				}

				g := New(cfg, committed)
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() {
					defer close(done)
					g.Run(ctx)
				}()

				tc.expect(t, g, blob, failing)
				cancel()
				<-done
			})
		})
	}
}

func TestGC_diskUsage(t *testing.T) {
	tests := []struct {
		name      string
		threshold units.Base2Bytes
		dir       func(t *testing.T) string
		expect    func(t *testing.T, used, total uint64, err error)
	}{
		{
			name: "usage of the file system holding the cache",
			dir:  func(t *testing.T) string { return t.TempDir() },
			expect: func(t *testing.T, used, total uint64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NotZero(total)
				assert.LessOrEqual(used, total)
			},
		},
		{
			name:      "cached bytes against the disk threshold",
			threshold: 100,
			dir:       func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
			expect: func(t *testing.T, used, total uint64, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.EqualValues(40, used)
				assert.EqualValues(100, total)
			},
		},
		{
			name: "missing cache dir",
			dir:  func(t *testing.T) string { return filepath.Join(t.TempDir(), "missing") },
			expect: func(t *testing.T, used, total uint64, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Zero(used)
				assert.Zero(total)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &GC{
				cfg: config.GCConfig{Policy: config.GCPolicyConfig{DiskThreshold: tc.threshold}},
				dir: tc.dir(t),
			}
			used, total, err := g.diskUsage(40)
			tc.expect(t, used, total, err)
		})
	}
}

func mockOrphanFiles(count int) map[string]time.Time {
	files := make(map[string]time.Time, count)
	for i := range count {
		files[fmt.Sprintf("%02d.blob.data", i)] = mockOld
	}

	return files
}
