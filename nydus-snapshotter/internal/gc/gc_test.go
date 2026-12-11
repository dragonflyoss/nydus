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
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alecthomas/units"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	storemocks "github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store/mocks"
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
		touched   map[string]time.Time
		running   map[string]struct{}
		committed map[string]struct{}
		canceled  bool
		prepare   func(t *testing.T, g *gc)
		expect    func(t *testing.T, dir string, s store.Store, err error)
	}{
		{
			name:  "keep a blob whose daemon started after the candidates were picked",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				calls := 0
				g.running = func(context.Context) (map[string]struct{}, error) {
					calls++
					if calls == 1 {
						return map[string]struct{}{}, nil
					}

					return map[string]struct{}{"a": {}}, nil
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "evict more orphans than a batch holds",
			files: mockOrphanFiles(evictBatchSize + 1),
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				entries, err := os.ReadDir(dir)
				assert.NoError(err)
				assert.Empty(entries)
			},
		},
		{
			name:  "keep the records a daemon start writes between batches",
			files: mockOrphanFiles(evictBatchSize + 1),
			prepare: func(t *testing.T, g *gc) {
				calls := 0
				g.running = func(context.Context) (map[string]struct{}, error) {
					calls++
					if calls < 3 {
						return map[string]struct{}{}, nil
					}

					running := make(map[string]struct{}, evictBatchSize+1)
					ids := make([]string, 0, evictBatchSize+1)
					for i := range evictBatchSize + 1 {
						id := fmt.Sprintf("%02d", i)
						running[id] = struct{}{}
						ids = append(ids, id)
					}

					assert.NoError(t, g.store.UpdateBlobs(ids, func(blob *store.Blob) { blob.UsageCount++ }))
					return running, nil
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, evictBatchSize+1)
			},
		},
		{
			name:     "stop a round whose context is done",
			files:    map[string]time.Time{"a.blob.data": mockOld},
			canceled: true,
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.Canceled)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:      "evict orphan blob",
			files:     map[string]time.Time{"a.blob.data": mockOld, "a.blob.meta": mockOld, "a.group.map": mockOld},
			committed: map[string]struct{}{"b": {}},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, "a.blob.data"))
				assert.NoFileExists(filepath.Join(dir, "a.blob.meta"))
				assert.NoFileExists(filepath.Join(dir, "a.group.map"))
			},
		},
		{
			name:      "keep blob of committed image within ttl",
			files:     map[string]time.Time{"a.blob.data": mockOld},
			touched:   map[string]time.Time{"a": mockOld},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:      "evict blob past ttl and forget it",
			files:     map[string]time.Time{"a.blob.data": mockOld},
			touched:   map[string]time.Time{"a": mockNow.Add(-48 * time.Hour)},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, "a.blob.data"))
				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
		{
			name:    "keep blob of running daemon",
			files:   map[string]time.Time{"a.blob.data": mockOld},
			touched: map[string]time.Time{"a": mockNow.Add(-48 * time.Hour)},
			running: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "keep recently written orphan",
			files: map[string]time.Time{"a.blob.meta": mockNow.Add(-time.Minute)},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.meta"))
			},
		},
		{
			name:      "keep blob with a future update time",
			files:     map[string]time.Time{"a.blob.data": mockOld},
			touched:   map[string]time.Time{"a": mockNow.Add(24 * 365 * time.Hour)},
			committed: map[string]struct{}{"a": {}},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "remove stale temporary meta",
			files: map[string]time.Time{".blob-meta-123.tmp": mockOld, ".blob-meta-456.tmp": mockNow},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, ".blob-meta-123.tmp"))
				assert.FileExists(filepath.Join(dir, ".blob-meta-456.tmp"))
			},
		},
		{
			name:  "ignore a file that is no blob",
			files: map[string]time.Time{"notes.txt": mockOld},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.FileExists(filepath.Join(dir, "notes.txt"))
			},
		},
		{
			name:  "running blobs cannot be told",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				g.running = func(context.Context) (map[string]struct{}, error) {
					return nil, errors.New("foo")
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "committed blobs cannot be told",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				g.committed = func(context.Context) (map[string]struct{}, error) {
					return nil, errors.New("foo")
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "running blobs cannot be told once the candidates are picked",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				calls := 0
				g.running = func(context.Context) (map[string]struct{}, error) {
					calls++
					if calls == 1 {
						return map[string]struct{}{}, nil
					}

					return nil, errors.New("foo")
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "running blobs take too long to tell once the candidates are picked",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				calls := 0
				g.running = func(ctx context.Context) (map[string]struct{}, error) {
					calls++
					if calls == 1 {
						return map[string]struct{}{}, nil
					}

					<-ctx.Done()
					return nil, ctx.Err()
				}
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, context.DeadlineExceeded)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "cache dir cannot be read",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				g.dir = filepath.Join(g.dir, "missing")
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "blobs cannot be read",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				m := storemocks.NewMockStore(gomock.NewController(t))
				m.EXPECT().ListBlobs().Return(nil, errors.New("foo")).Times(1)
				g.store = m
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "foo")
				assert.FileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:  "evict a blob whose record cannot be deleted",
			files: map[string]time.Time{"a.blob.data": mockOld},
			prepare: func(t *testing.T, g *gc) {
				m := storemocks.NewMockStore(gomock.NewController(t))
				gomock.InOrder(
					m.EXPECT().ListBlobs().Return(nil, nil).Times(1),
					m.EXPECT().DeleteBlobs([]string{"a"}).Return(errors.New("foo")).Times(1),
				)
				g.store = m
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.NoFileExists(filepath.Join(dir, "a.blob.data"))
			},
		},
		{
			name:    "keep an orphan whose file cannot be removed and remember it",
			touched: map[string]time.Time{"a": mockOld},
			prepare: func(t *testing.T, g *gc) {
				assert.NoError(t, os.MkdirAll(filepath.Join(g.dir, "a.blob.data", "child"), 0o755))
				assert.NoError(t, os.Chtimes(filepath.Join(g.dir, "a.blob.data"), mockOld, mockOld))
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.DirExists(filepath.Join(dir, "a.blob.data"))
				blobs, err := s.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 1)
				assert.Equal("a", blobs[0].ID)
			},
		},
		{
			name: "keep a stale temporary file that cannot be removed",
			prepare: func(t *testing.T, g *gc) {
				assert.NoError(t, os.MkdirAll(filepath.Join(g.dir, ".blob-meta-123.tmp", "child"), 0o755))
				assert.NoError(t, os.Chtimes(filepath.Join(g.dir, ".blob-meta-123.tmp"), mockOld, mockOld))
			},
			expect: func(t *testing.T, dir string, s store.Store, err error) {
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

				s, err := store.New(filepath.Join(t.TempDir(), "nydusd.db"))
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				defer s.Close()
				for id, at := range tc.touched {
					assert.NoError(t, s.PutBlobs([]*store.Blob{{ID: id, UpdatedAt: at}}))
				}

				g := &gc{
					cfg:       mockGCConfig,
					dir:       dir,
					store:     s,
					running:   func(context.Context) (map[string]struct{}, error) { return tc.running, nil },
					committed: func(context.Context) (map[string]struct{}, error) { return tc.committed, nil },
					lock:      &sync.Mutex{},
				}
				if tc.prepare != nil {
					tc.prepare(t, g)
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.canceled {
					cancel()
				}

				start := time.Now()
				err = g.evict(ctx)
				assert.LessOrEqual(t, time.Since(start), recheckTimeout)
				tc.expect(t, dir, s, err)
			})
		})
	}
}

func TestGC_evictBatch(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, g *gc, dir string)
	}{
		{
			name: "keep blob whose prefetch lock is held",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.prefetch.lock")
				assert.NoError(os.WriteFile(lock, nil, 0o644))
				f, err := os.Open(lock)
				assert.NoError(err)
				defer f.Close()
				assert.NoError(unix.Flock(int(f.Fd()), unix.LOCK_EX))

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 1)
				assert.FileExists(lock)
			},
		},
		{
			name: "evict blob whose prefetch lock is free",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.prefetch.lock")
				assert.NoError(os.WriteFile(lock, nil, 0o644))

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Empty(blobs)
				assert.NoFileExists(lock)
			},
		},
		{
			name: "evict blob without a prefetch lock and remove newly created sidecars",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				groupMap := filepath.Join(dir, "a.group.map")
				assert.NoError(os.WriteFile(data, nil, 0o644))
				assert.NoError(os.WriteFile(groupMap, nil, 0o644))

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Empty(blobs)
				assert.NoFileExists(data)
				assert.NoFileExists(groupMap)
				assert.NoFileExists(filepath.Join(dir, "a.prefetch.lock"))
			},
		},
		{
			name: "evict blob when held lock belongs to an unlinked inode",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				lock := filepath.Join(dir, "a.prefetch.lock")
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(lock, nil, 0o600))
				assert.NoError(os.WriteFile(data, nil, 0o644))
				stale, err := os.Open(lock)
				assert.NoError(err)
				defer stale.Close()
				assert.NoError(unix.Flock(int(stale.Fd()), unix.LOCK_EX))
				assert.NoError(os.Remove(lock))

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Empty(blobs)
				assert.NoFileExists(data)
				assert.NoFileExists(lock)
			},
		},
		{
			name: "keep blob whose prefetch lock cannot be opened",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.WriteFile(data, nil, 0o644))
				g.dir = data

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 1)
				assert.FileExists(data)
			},
		},
		{
			name: "keep blob whose file cannot be removed",
			expect: func(t *testing.T, g *gc, dir string) {
				assert := assert.New(t)
				data := filepath.Join(dir, "a.blob.data")
				assert.NoError(os.MkdirAll(filepath.Join(data, "child"), 0o755))
				assert.NoError(os.Chtimes(data, mockOld, mockOld))

				assert.NoError(g.evictBatch(t.Context(), []eviction{{blob: &blob{id: "a"}, reason: metrics.EvictionReasonOrphan}}))
				blobs, err := g.store.ListBlobs()
				assert.NoError(err)
				assert.Len(blobs, 1)
				assert.DirExists(data)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s, err := store.New(filepath.Join(t.TempDir(), "nydusd.db"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer s.Close()
			assert.NoError(t, s.PutBlobs([]*store.Blob{{ID: "a", UpdatedAt: mockOld}}))

			running := func(context.Context) (map[string]struct{}, error) { return nil, nil }
			tc.expect(t, &gc{cfg: mockGCConfig, dir: dir, store: s, running: running, lock: &sync.Mutex{}}, dir)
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
			candidates: []*blob{{id: "a", size: 10, accessTime: mockOld}},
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
				{id: "recent", size: 20, accessTime: mockNow.Add(-time.Minute)},
				{id: "oldest", size: 20, accessTime: mockNow.Add(-3 * time.Hour)},
				{id: "older", size: 20, accessTime: mockNow.Add(-2 * time.Hour)},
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
			candidates: []*blob{{id: "a", size: 20, accessTime: mockOld}},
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
				{id: "linked", accessTime: mockNow.Add(-3 * time.Hour)},
				{id: "a", size: 40, accessTime: mockOld},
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
			candidates: []*blob{{id: "a", size: 5, accessTime: mockOld}},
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
			g := &gc{cfg: mockGCConfig}
			tc.expect(t, g.selectByDiskUsage(t.Context(), tc.used, tc.total, tc.freed, tc.candidates))
		})
	}
}

func TestGC_Run(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, g *gc, blob string, failing *atomic.Bool)
	}{
		{
			name: "run a round every interval",
			expect: func(t *testing.T, g *gc, blob string, failing *atomic.Bool) {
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
			expect: func(t *testing.T, g *gc, blob string, failing *atomic.Bool) {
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
				running := func(context.Context) (map[string]struct{}, error) {
					if failing.Load() {
						return nil, errors.New("foo")
					}

					return map[string]struct{}{}, nil
				}

				s, err := store.New(filepath.Join(t.TempDir(), "nydusd.db"))
				if !assert.NoError(t, err) {
					t.FailNow()
				}
				defer s.Close()

				committed := func(context.Context) (map[string]struct{}, error) {
					return map[string]struct{}{}, nil
				}

				g := New(cfg, s, &sync.Mutex{}, running, committed).(*gc)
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

func TestGC_evictWaitsForStartingDaemons(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T, g *gc, lock *sync.RWMutex, blob string, picked <-chan struct{})
	}{
		{
			name: "wait for a starting daemon before evicting",
			expect: func(t *testing.T, g *gc, lock *sync.RWMutex, blob string, picked <-chan struct{}) {
				assert := assert.New(t)
				lock.RLock()

				done := make(chan error, 1)
				go func() {
					done <- g.evict(t.Context())
				}()

				<-picked
				assert.Never(func() bool { return len(done) > 0 }, 200*time.Millisecond, 10*time.Millisecond)
				assert.FileExists(blob)

				lock.RUnlock()
				assert.NoError(<-done)
				assert.NoFileExists(blob)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.New()
			cfg.RootDir = t.TempDir()
			cfg.GC = mockGCConfig
			assert.NoError(t, os.Mkdir(cfg.CacheDir(), 0o700))
			blob := filepath.Join(cfg.CacheDir(), "a.blob.data")
			assert.NoError(t, os.WriteFile(blob, []byte("data"), 0o644))
			assert.NoError(t, os.Chtimes(blob, mockOld, mockOld))

			picked := make(chan struct{})
			var once sync.Once
			running := func(context.Context) (map[string]struct{}, error) {
				once.Do(func() { close(picked) })
				return map[string]struct{}{}, nil
			}

			s, err := store.New(filepath.Join(t.TempDir(), "nydusd.db"))
			if !assert.NoError(t, err) {
				t.FailNow()
			}
			defer s.Close()

			committed := func(context.Context) (map[string]struct{}, error) {
				return map[string]struct{}{}, nil
			}

			var lock sync.RWMutex
			g := New(cfg, s, &lock, running, committed).(*gc)
			tc.expect(t, g, &lock, blob, picked)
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
			g := &gc{cfg: mockGCConfig, dir: tc.dir(t)}
			g.cfg.Policy.DiskThreshold = tc.threshold
			used, total, err := g.diskUsage(40)
			tc.expect(t, used, total, err)
		})
	}
}

func mockOrphanFiles(n int) map[string]time.Time {
	files := make(map[string]time.Time, n)
	for i := range n {
		files[fmt.Sprintf("%02d.blob.data", i)] = mockOld
	}

	return files
}
