/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package snapshot

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/containerd/containerd/v2/core/snapshots/storage"
)

// batchResult carries the outcome of a queued write to its caller.
type batchResult struct {
	// err is the transaction commit error, or nil on success.
	err error

	// isLeader reports that this caller was elected to lead the next batch.
	isLeader bool

	// retry reports that this write failed inside a shared batch and should
	// re-run in its own transaction.
	retry bool
}

// batchWrite is one write callback waiting to commit in a shared transaction.
type batchWrite struct {
	// ctx is the caller's context, checked before executing fn so canceled
	// callers do not mutate metadata or fail their batch peers.
	ctx context.Context

	// fn is the pure metadata mutation to execute inside the write transaction.
	fn storage.TransactionCallback

	// done receives the batchResult for this write.
	done chan batchResult
}

// batcher groups concurrent metadata writes into shared transactions
// (leader-follower group commit, as in LevelDB/RocksDB and bbolt's DB.Batch):
//
//	solo writer:  running==false ─▶ leads at once (0 timer delay) ─▶ 1 fsync
//	burst wave:   #1 leads fsync #1 ─▶ #2..#N queue in pending
//	              ─▶ #1 hands leadership to #2 and returns immediately
//	              ─▶ #2 commits #2..#N together in fsync #2
//
// Callbacks must be pure metadata operations with no external side effects.
type batcher struct {
	// metaStore is the underlying bbolt-backed snapshot metadata store.
	metaStore *storage.MetaStore

	// mu guards running and pending.
	mu sync.Mutex

	// running reports whether a leader goroutine is committing a batch or
	// about to drain pending.
	running bool

	// pending holds followers waiting for the next batch commit.
	pending []*batchWrite
}

// newBatcher returns a batcher over metaStore.
func newBatcher(metaStore *storage.MetaStore) *batcher {
	return &batcher{metaStore: metaStore}
}

// write runs fn in a writable metadata transaction, coalescing with concurrent
// callers when a commit is already in flight.
func (b *batcher) write(ctx context.Context, fn storage.TransactionCallback) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	write := &batchWrite{
		ctx:  ctx,
		fn:   fn,
		done: make(chan batchResult, 1),
	}

	b.mu.Lock()
	if !b.running {
		b.running = true
		b.mu.Unlock()
		b.run([]*batchWrite{write})
	} else {
		b.pending = append(b.pending, write)
		b.mu.Unlock()
	}

	res := <-write.done
	if res.isLeader {
		b.mu.Lock()
		batch := b.pending
		b.pending = nil
		b.mu.Unlock()

		b.run(batch)
		res = <-write.done
	}

	if res.retry {
		var recovered any
		err := b.metaStore.WithTransaction(ctx, true, func(ctx context.Context) (err error) {
			defer func() {
				if recovered = recover(); recovered != nil {
					err = errors.New("batch write panicked")
				}
			}()

			return fn(ctx)
		})
		if recovered != nil {
			panic(recovered)
		}

		return err
	}

	return res.err
}

// run executes batch in one writable transaction, skipping canceled callers
// and evicting any failing or panicking write to retry on its own goroutine.
func (b *batcher) run(batch []*batchWrite) {
	defer b.handoff()

	active := batch[:0]
	for _, write := range batch {
		if err := write.ctx.Err(); err != nil {
			write.done <- batchResult{err: err}
			continue
		}

		active = append(active, write)
	}
	batch = active

	for len(batch) > 0 {
		failIdx := -1
		var recovered any
		err := b.metaStore.WithTransaction(context.Background(), true, func(ctx context.Context) (err error) {
			defer func() {
				if recovered = recover(); recovered != nil {
					err = errors.New("batch write panicked")
				}
			}()

			for i, write := range batch {
				failIdx = i
				if err := write.fn(ctx); err != nil {
					return err
				}
			}

			failIdx = -1
			return nil
		})

		if recovered != nil || (failIdx >= 0 && len(batch) > 1) {
			failed := batch[failIdx]
			batch = slices.Delete(batch, failIdx, failIdx+1)
			failed.done <- batchResult{retry: true}
			continue
		}

		for _, write := range batch {
			write.done <- batchResult{err: err}
		}

		return
	}
}

// handoff wakes the next queued leader or clears running when idle.
func (b *batcher) handoff() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.pending) > 0 {
		b.pending[0].done <- batchResult{isLeader: true}
		return
	}

	b.running = false
}
