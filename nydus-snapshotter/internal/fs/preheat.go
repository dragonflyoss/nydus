/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/containerd/errdefs"
	"github.com/containerd/log"
	"github.com/opencontainers/go-digest"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/systemd"
)

// PreheatState is the state of a preheat.
type PreheatState string

const (
	// PreheatStatePending is a preheat whose unit is starting.
	PreheatStatePending PreheatState = "pending"

	// PreheatStateRunning is a preheat downloading the blobs of the image.
	PreheatStateRunning PreheatState = "running"

	// PreheatStateSucceeded is a preheat that downloaded every blob of the
	// image.
	PreheatStateSucceeded PreheatState = "succeeded"

	// PreheatStateFailed is a preheat that stopped at the first blob that
	// failed.
	PreheatStateFailed PreheatState = "failed"
)

// finished reports whether the state is terminal.
func (s PreheatState) finished() bool {
	return s == PreheatStateSucceeded || s == PreheatStateFailed
}

const (
	// preheatStateFile is the state a preheat process rewrites.
	preheatStateFile = "state.json"

	// preheatRetention keeps a finished preheat long enough for its state to
	// be read.
	preheatRetention = 24 * time.Hour
)

// preheatPollInterval is how often the unit of a running preheat is checked.
var preheatPollInterval = 5 * time.Second

// PreheatCredential is the registry credential of one preheat: a username
// and a password, or a bearer token.
type PreheatCredential struct {
	// Username is the username of the registry.
	Username string

	// Password is the password of the registry.
	Password string

	// BearerToken is the token sent to the registry as is.
	BearerToken string
}

// apply sets the credential on a nydus config.
func (c *PreheatCredential) apply(cfg *config.NydusConfig) {
	if c.BearerToken != "" {
		cfg.Backend.Config.RegistryToken = c.BearerToken
		return
	}

	cfg.Backend.Config.Auth = base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Password))
}

// PreheatBlob is a blob of the image of a preheat.
type PreheatBlob struct {
	// Digest is the digest of the blob, as the registry names it.
	Digest string `json:"digest"`

	// ContentLength is the uncompressed size of the blob in bytes.
	ContentLength uint64 `json:"content_length"`

	// FinishedContentLength is the uncompressed size of the downloaded part
	// of the blob in bytes.
	FinishedContentLength uint64 `json:"finished_content_length"`

	// IsFinished reports whether the blob is downloaded completely.
	IsFinished bool `json:"is_finished"`
}

// Preheat is the preheat of an image: one process that downloads every blob
// the image references into the cache. The JSON tags match state.json written
// by nydus preheat, refer to the Preheat section of docs/nydus.md.
type Preheat struct {
	// State is the state of the preheat.
	State PreheatState `json:"state"`

	// Blobs are the blobs of the image, in the order of the state file.
	Blobs []PreheatBlob `json:"blobs"`

	// Description is the reason of a failure. It never holds the credential.
	Description string `json:"description"`

	// CreatedAt is when the preheat was started.
	CreatedAt time.Time `json:"-"`

	// UpdatedAt is when the preheat last changed.
	UpdatedAt time.Time `json:"updated_at"`
}

// expired reports whether a finished preheat is older than preheatRetention.
func (p *Preheat) expired() bool {
	return p.State.finished() && time.Since(p.UpdatedAt) > preheatRetention
}

// preheater runs up to maxConcurrent image preheats at once.
type preheater struct {
	// fs provides config, systemd, store, hosts and config rendering.
	fs *fileSystem

	// maxConcurrent is the maximum number of images preheated at once.
	maxConcurrent int

	// ctx bounds active preheat goroutines until run exits.
	ctx context.Context

	// cancel cancels ctx when run exits.
	cancel context.CancelFunc

	// wg waits for active preheat goroutines when run exits.
	wg sync.WaitGroup

	// mu guards jobs and serializes cancel with wg.Go.
	mu sync.Mutex

	// jobs holds every active and retained finished preheat by image.
	jobs map[daemonID]*Preheat
}

// newPreheater returns a preheater running at most maxConcurrent preheats at
// once.
func newPreheater(fs *fileSystem, maxConcurrent int) *preheater {
	ctx, cancel := context.WithCancel(context.Background())
	return &preheater{
		fs:            fs,
		maxConcurrent: max(1, maxConcurrent),
		ctx:           ctx,
		cancel:        cancel,
		jobs:          make(map[daemonID]*Preheat),
	}
}

// Preheat starts the preheat of the image, read with the credential. A
// pending or running preheat of the same image is left as it is and the
// credential is not used; a finished one is replaced. When
// max_concurrent_images preheats are already active, it returns
// errdefs.ErrResourceExhausted.
//
//	Preheat ─▶ pending ─▶ running ─▶ succeeded or failed, kept 24h
//	             │ start     │ nydusd-preheat-<id>.service exits
func (p *preheater) Preheat(ctx context.Context, image *Image, credential *PreheatCredential) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	id, err := daemonIDFromChainID(image.ChainID)
	if err != nil {
		return err
	}

	ref, err := registry.ParseReference(image.Ref)
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ctx.Err() != nil {
		return fmt.Errorf("preheater is stopping: %w", errdefs.ErrUnavailable)
	}

	active := 0
	for existingID, existing := range p.jobs {
		if existing.expired() {
			delete(p.jobs, existingID)
			continue
		}

		if !existing.State.finished() {
			active++
		}
	}

	if existing := p.jobs[id]; existing != nil && !existing.State.finished() {
		return nil
	}

	if active >= p.maxConcurrent {
		return fmt.Errorf("at most %d images may preheat at once: %w", p.maxConcurrent, errdefs.ErrResourceExhausted)
	}

	now := time.Now()
	job := &Preheat{
		State:     PreheatStatePending,
		CreatedAt: now,
		UpdatedAt: now,
	}
	p.jobs[id] = job
	p.wg.Go(func() { p.runJob(p.ctx, id, image, ref, credential, job) })
	return nil
}

// StatPreheat returns the state of the preheat of an image. A running preheat
// reads its live blob progress from state.json; pending and finished preheats
// are answered from memory.
func (p *preheater) StatPreheat(chainID string) (*Preheat, error) {
	id, err := daemonIDFromChainID(chainID)
	if err != nil {
		return nil, err
	}

	preheat := p.load(id)
	if preheat == nil {
		return nil, fmt.Errorf("preheat %s: %w", id.ChainID(), errdefs.ErrNotFound)
	}

	if preheat.State != PreheatStateRunning {
		return preheat, nil
	}

	path := filepath.Join(p.fs.cfg.Load().PreheatRuntimeDir(string(id)), preheatStateFile)
	var progress Preheat
	if err := p.readProgress(path, &progress); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// The process either has not written yet or just finished and had
			// its directory removed; re-read memory to catch the transition.
			if latest := p.load(id); latest != nil {
				return latest, nil
			}

			return preheat, nil
		}

		return nil, err
	}

	preheat.Blobs = progress.Blobs
	if !progress.UpdatedAt.IsZero() {
		preheat.UpdatedAt = progress.UpdatedAt
	}

	return preheat, nil
}

// load returns a copy of the in-memory state of a preheat, or nil when absent
// or expired.
func (p *preheater) load(id daemonID) *Preheat {
	p.mu.Lock()
	defer p.mu.Unlock()

	job := p.jobs[id]
	if job == nil {
		return nil
	}

	if job.expired() {
		delete(p.jobs, id)
		return nil
	}

	copied := *job
	copied.Blobs = slices.Clone(job.Blobs)
	return &copied
}

// cleanup stops any preheat units a previous run left behind and removes their
// runtime directories, including any credentials left on tmpfs.
func (p *preheater) cleanup(ctx context.Context) {
	cfg := p.fs.cfg.Load()
	entries, err := os.ReadDir(cfg.PreheatRuntimesDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		log.G(ctx).WithError(err).Warn("read preheat directories")
	}

	if len(entries) == 0 {
		return
	}

	units, err := p.fs.systemd.ListUnits(ctx, cfg.Cgroup.Slice, preheatUnitPattern)
	if err != nil {
		log.G(ctx).WithError(err).Warn("list stale preheat units")
	}

	for name, state := range units {
		if state.Stopped() {
			continue
		}

		if err := p.fs.systemd.StopUnit(ctx, name); err != nil {
			log.G(ctx).WithError(err).WithField("unit", name).Warn("stop stale preheat unit")
		}
	}

	for _, entry := range entries {
		if _, ok := daemonIDFromHex(entry.Name()); !ok {
			continue
		}

		path := filepath.Join(cfg.PreheatRuntimesDir(), entry.Name())
		if err := os.RemoveAll(path); err != nil {
			log.G(ctx).WithError(err).WithField("path", path).Warn("remove stale preheat directory")
		}
	}
}

// run stops accepting new preheats and waits for active ones to exit once ctx
// is done.
func (p *preheater) run(ctx context.Context) {
	<-ctx.Done()

	p.mu.Lock()
	p.cancel()
	p.mu.Unlock()

	p.wg.Wait()
}

// runJob takes a preheat from pending to its result: it starts the unit, polls
// until it exits and records the outcome.
func (p *preheater) runJob(ctx context.Context, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential, job *Preheat) {
	cfg := p.fs.cfg.Load()
	dir := cfg.PreheatRuntimeDir(string(id))
	if err := p.startUnit(ctx, cfg, id, image, ref, credential, dir); err != nil {
		if ctx.Err() != nil {
			if removeErr := os.RemoveAll(dir); removeErr != nil {
				log.G(ctx).WithError(removeErr).WithField("path", dir).Error("remove preheat directory")
			}

			return
		}

		p.finish(ctx, id, job, dir, err)
		return
	}

	p.mu.Lock()
	job.State = PreheatStateRunning
	p.mu.Unlock()

	unit := id.PreheatUnit()
	metrics.RunningPreheats.Inc()
	defer metrics.RunningPreheats.Dec()
	log.G(ctx).WithField("unit", unit).Info("preheat is running")

	// The poll fails only once the snapshotter stops. A failed check counts
	// as still running: the connection to systemd is made again.
	if err := wait.PollUntilContextCancel(ctx, preheatPollInterval, false, func(ctx context.Context) (bool, error) {
		state, err := p.fs.systemd.ActiveState(ctx, unit)
		return err == nil && state.Stopped(), nil
	}); err != nil {
		return
	}

	p.finish(ctx, id, job, dir, nil)
}

// startUnit prepares the runtime dir, seeds the cache, renders the config with
// the credential and starts the preheat unit.
func (p *preheater) startUnit(ctx context.Context, cfg *config.Config, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential, dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	layer, err := NewBootstrapLayer(image.SnapshotFSDir)
	if err != nil {
		return err
	}

	blobs, err := layer.Blobs()
	if err != nil {
		return err
	}

	if err := p.linkCacheBlobMetas(cfg, layer, blobs); err != nil {
		return err
	}

	endpoint, err := p.fs.hosts.Resolve(ref.Registry)
	if err != nil {
		return err
	}

	// The credential lives in the saved config from here on.
	nydusConfig := config.NewNydusConfig(cfg)
	credential.apply(nydusConfig)
	if err := p.fs.writeNydusConfig(nydusConfig, ref, endpoint, dir, filepath.Join(dir, "config.yaml")); err != nil {
		return err
	}

	unit, err := p.preheatUnit(cfg, id, ref, layer.snapshotBootstrapPath(), dir)
	if err != nil {
		return err
	}

	// The unit is Type=exec: its start job ends once the binary runs.
	if err := p.fs.systemd.StartTransientUnit(ctx, unit); err != nil {
		return fmt.Errorf("%w, see journalctl -u %s", err, unit.Name)
	}

	return nil
}

// linkCacheBlobMetas links the layer's blob metas into the cache under gcLock so
// cache GC does not race with linking them.
func (p *preheater) linkCacheBlobMetas(cfg *config.Config, layer *BootstrapLayer, blobs []string) error {
	if p.fs.gcLock != nil {
		p.fs.gcLock.Lock()
		defer p.fs.gcLock.Unlock()
	}

	return layer.linkCacheBlobMetas(cfg.CacheDir(), blobs)
}

// preheatUnit returns the transient unit running a preheat. It runs in the
// daemons' slice with the limits of one daemon, and logs to the journal as a
// daemon does.
func (p *preheater) preheatUnit(cfg *config.Config, id daemonID, ref *registry.Reference, bootstrap, dir string) (*systemd.Unit, error) {
	binary, err := filepath.EvalSymlinks(cfg.Nydusd.Binary)
	if err != nil {
		return nil, fmt.Errorf("resolve nydus binary: %w", err)
	}

	return &systemd.Unit{
		Name:        id.PreheatUnit(),
		Description: "nydus preheat of " + ref.Name,
		Slice:       cfg.Cgroup.Slice,
		ExecStart: []string{
			binary, "preheat",
			"--bootstrap", bootstrap,
			"--config", filepath.Join(dir, "config.yaml"),
			"--state-file", filepath.Join(dir, preheatStateFile),
			"--log-level", cfg.Nydusd.Log.Level,
			"--log-journald",
		},
		TimeoutStop:      cfg.Nydusd.MountTimeout,
		LimitNOFILE:      limitNOFILE,
		SyslogIdentifier: "nydusd-preheat",
		LogExtraFields:   []string{"NYDUS_CHAIN_ID=" + id.ChainID()},
		Resources: systemd.Resources{
			MemoryHigh: uint64(cfg.Cgroup.Daemon.MemoryHigh),
			CPUs:       cfg.Cgroup.Daemon.CPUs,
		},
	}, nil
}

// finish captures the final progress, removes the runtime dir (including its
// credential), records blob metadata and exposes the terminal state in memory.
func (p *preheater) finish(ctx context.Context, id daemonID, job *Preheat, dir string, startErr error) {
	unit := id.PreheatUnit()
	logger := log.G(ctx).WithField("unit", unit)

	var progress Preheat
	if startErr == nil {
		if err := p.readProgress(filepath.Join(dir, preheatStateFile), &progress); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.WithError(err).Warn("read the state of a finished preheat")
		}
	}

	if err := os.RemoveAll(dir); err != nil {
		logger.WithError(err).WithField("path", dir).Error("remove the directory of a finished preheat, which holds its credential")
	}

	if !progress.State.finished() {
		progress.State = PreheatStateFailed
		progress.UpdatedAt = time.Now()
		progress.Description = "preheat process exited without a result, see journalctl -u " + unit
		if startErr != nil {
			progress.Description = "start preheat: " + startErr.Error()
		}
	}

	p.recordBlobs(ctx, &progress)

	p.mu.Lock()
	job.State = progress.State
	job.Blobs = progress.Blobs
	job.Description = progress.Description
	job.UpdatedAt = progress.UpdatedAt
	p.mu.Unlock()

	if progress.State == PreheatStateSucceeded {
		metrics.PreheatsTotal.WithLabelValues(metrics.ResultSuccess).Inc()
		logger.Info("preheat succeeded")
		return
	}

	metrics.PreheatsTotal.WithLabelValues(metrics.ResultFailure).Inc()
	logger.WithField("description", progress.Description).Warn("preheat failed")
}

// recordBlobs records what a finished preheat tells of its blobs: their size,
// and when each was downloaded completely or left unfinished by the failure.
func (p *preheater) recordBlobs(ctx context.Context, progress *Preheat) {
	preheated := make(map[string]PreheatBlob, len(progress.Blobs))
	ids := make([]string, 0, len(progress.Blobs))
	for _, blob := range progress.Blobs {
		// Blob IDs name cache files, so only sha256 digests count.
		parsed, err := digest.Parse(blob.Digest)
		if err != nil || parsed.Algorithm() != digest.SHA256 {
			continue
		}

		preheated[parsed.Encoded()] = blob
		ids = append(ids, parsed.Encoded())
	}

	finishedAt := progress.UpdatedAt.UTC()
	if err := p.fs.store.UpdateBlobs(ids, func(blob *store.Blob) {
		blob.ContentLength = preheated[blob.ID].ContentLength
		if preheated[blob.ID].IsFinished {
			blob.PreheatedAt = finishedAt
		} else {
			blob.FailedAt = finishedAt
		}

		// A daemon may have used the blob since the preheat finished.
		if finishedAt.After(blob.UpdatedAt) {
			blob.UpdatedAt = finishedAt
		}
	}); err != nil {
		log.G(ctx).WithError(err).Warn("record preheat blobs")
	}
}

// readProgress decodes state.json written by nydus preheat.
func (p *preheater) readProgress(path string, progress *Preheat) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	if err := json.Unmarshal(data, progress); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}

	return nil
}
