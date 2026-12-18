/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/snapshots"
	"github.com/containerd/containerd/v2/core/snapshots/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBatcher_CoalescesConcurrentWrites(t *testing.T) {
	ms, err := storage.NewMetaStore(filepath.Join(t.TempDir(), metadataFileName))
	require.NoError(t, err)
	defer func() { assert.NoError(t, ms.Close()) }()

	b := newBatcher(ms)
	const workers = 64

	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("k8s.io/%d/container", idx)
			errs[idx] = b.write(t.Context(), func(ctx context.Context) error {
				_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, "")
				return err
			})
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		assert.NoErrorf(t, err, "worker %d", i)
	}

	var count int
	require.NoError(t, ms.WithTransaction(t.Context(), false, func(ctx context.Context) error {
		return storage.WalkInfo(ctx, func(context.Context, snapshots.Info) error {
			count++
			return nil
		})
	}))
	assert.Equal(t, workers, count)
}

func TestBatcher_IsolatesFailingCalls(t *testing.T) {
	ms, err := storage.NewMetaStore(filepath.Join(t.TempDir(), metadataFileName))
	require.NoError(t, err)
	defer func() { assert.NoError(t, ms.Close()) }()

	b := newBatcher(ms)
	sentinelErr := errors.New("boom")
	const workers = 40

	releaseLeader, leaderDone := blockLeader(t, b, "k8s.io/leader")

	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			errs[idx] = b.write(t.Context(), func(ctx context.Context) error {
				if idx%5 == 0 {
					return sentinelErr
				}

				key := fmt.Sprintf("k8s.io/%d/container", idx)
				_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, "")
				return err
			})
		}(i)
	}

	require.Eventually(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.pending) == workers
	}, time.Second, time.Millisecond)

	close(releaseLeader)
	require.NoError(t, <-leaderDone)
	wg.Wait()

	for i, err := range errs {
		if i%5 == 0 {
			assert.ErrorIs(t, err, sentinelErr, "worker %d", i)
		} else {
			assert.NoError(t, err, "worker %d", i)
		}
	}

	// Solo failure also returns its error directly without extra side effects.
	err = b.write(t.Context(), func(context.Context) error {
		return sentinelErr
	})
	assert.ErrorIs(t, err, sentinelErr)
}

func TestBatcher_IsolatesPanickingCall(t *testing.T) {
	ms, err := storage.NewMetaStore(filepath.Join(t.TempDir(), metadataFileName))
	require.NoError(t, err)
	defer func() { assert.NoError(t, ms.Close()) }()

	b := newBatcher(ms)

	// Solo panic must roll back bbolt's write lock and re-panic on the caller.
	assert.PanicsWithValue(t, "solo panic", func() {
		_ = b.write(t.Context(), func(context.Context) error {
			panic("solo panic")
		})
	})

	// Multi-call batch panic must not deadlock peers or poison future writes.
	releaseLeader, leaderDone := blockLeader(t, b, "k8s.io/leader")

	var wg sync.WaitGroup
	var peerErr error
	var recovered any

	wg.Add(2)
	go func() {
		defer wg.Done()
		defer func() { recovered = recover() }()
		_ = b.write(t.Context(), func(context.Context) error {
			panic("batch panic")
		})
	}()
	go func() {
		defer wg.Done()
		peerErr = b.write(t.Context(), func(ctx context.Context) error {
			_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, "k8s.io/peer", "")
			return err
		})
	}()

	require.Eventually(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.pending) == 2
	}, time.Second, time.Millisecond)

	close(releaseLeader)
	require.NoError(t, <-leaderDone)
	wg.Wait()

	assert.Equal(t, "batch panic", recovered)
	assert.NoError(t, peerErr)

	// Subsequent writes still succeed (no leaked bbolt write lock).
	require.NoError(t, b.write(t.Context(), func(ctx context.Context) error {
		_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, "k8s.io/after-panic", "")
		return err
	}))
}

func TestBatcher_SkipsCanceledContext(t *testing.T) {
	ms, err := storage.NewMetaStore(filepath.Join(t.TempDir(), metadataFileName))
	require.NoError(t, err)
	defer func() { assert.NoError(t, ms.Close()) }()

	b := newBatcher(ms)

	// Already-canceled context returns immediately before queuing.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	called := false
	err = b.write(canceledCtx, func(context.Context) error {
		called = true
		return nil
	})
	assert.ErrorIs(t, err, context.Canceled)
	assert.False(t, called)

	// Context canceled while queued in pending is skipped without running fn.
	releaseLeader, leaderDone := blockLeader(t, b, "k8s.io/leader")

	queuedCtx, cancelQueued := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	var queuedErr, peerErr error
	queuedCalled := false

	wg.Add(2)
	go func() {
		defer wg.Done()
		queuedErr = b.write(queuedCtx, func(ctx context.Context) error {
			queuedCalled = true
			_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, "k8s.io/canceled", "")
			return err
		})
	}()
	go func() {
		defer wg.Done()
		peerErr = b.write(t.Context(), func(ctx context.Context) error {
			_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, "k8s.io/peer", "")
			return err
		})
	}()

	// Wait until both followers are queued, then cancel one before releasing.
	require.Eventually(t, func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return len(b.pending) == 2
	}, time.Second, time.Millisecond)
	cancelQueued()

	close(releaseLeader)
	require.NoError(t, <-leaderDone)
	wg.Wait()

	assert.ErrorIs(t, queuedErr, context.Canceled)
	assert.False(t, queuedCalled)
	assert.NoError(t, peerErr)
}

func blockLeader(t *testing.T, b *batcher, key string) (chan struct{}, chan error) {
	t.Helper()

	release := make(chan struct{})
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- b.write(t.Context(), func(ctx context.Context) error {
			close(started)
			<-release
			_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, "")
			return err
		})
	}()
	<-started
	return release, done
}

func BenchmarkBatcher_WriteParallel(b *testing.B) {
	ms, err := storage.NewMetaStore(filepath.Join(b.TempDir(), metadataFileName))
	require.NoError(b, err)
	defer func() { _ = ms.Close() }()

	wb := newBatcher(ms)
	var seq sync.Mutex
	var next int

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			seq.Lock()
			id := next
			next++
			seq.Unlock()

			key := fmt.Sprintf("k8s.io/%d/container", id)
			if err := wb.write(b.Context(), func(ctx context.Context) error {
				_, err := storage.CreateSnapshot(ctx, snapshots.KindActive, key, "")
				return err
			}); err != nil {
				b.Errorf("create %s: %v", key, err)
			}
		}
	})
}
