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
	"sync/atomic"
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

	// blobIDs are the hex blob IDs protected from cache GC while active,
	// cleared once the outcome is persisted in the store.
	blobIDs []string
}

// expired reports whether a finished preheat is older than preheatRetention.
func (p *Preheat) expired() bool {
	return p.State.finished() && time.Since(p.UpdatedAt) > preheatRetention
}

// preheater runs up to maxConcurrent image preheats at once.
type preheater struct {
	// cfg is the current config, swapped on reload.
	cfg *atomic.Pointer[config.Config]

	// systemd starts and stops preheat units.
	systemd systemd.Systemd

	// store persists the blobs of finished preheats.
	store store.Store

	// gcLock is held from linking a preheat's blob metas into the cache until
	// its job protects them, so cache GC never evicts them meanwhile.
	gcLock sync.Locker

	// maxConcurrent is the maximum number of images preheated at once.
	maxConcurrent int

	// ctx is canceled by close to stop every active preheat goroutine.
	ctx context.Context

	// cancel cancels ctx when close is called.
	cancel context.CancelFunc

	// wg waits for active preheat goroutines when close is called.
	wg sync.WaitGroup

	// mu guards jobs and serializes close with wg.Go.
	mu sync.Mutex

	// jobs holds every active and retained finished preheat by image.
	jobs map[daemonID]*Preheat
}

// newPreheater returns a preheater running at most max_concurrent_images
// preheats at once.
func newPreheater(cfg *atomic.Pointer[config.Config], systemd systemd.Systemd, store store.Store, gcLock sync.Locker) *preheater {
	ctx, cancel := context.WithCancel(context.Background())
	return &preheater{
		cfg:           cfg,
		systemd:       systemd,
		store:         store,
		gcLock:        gcLock,
		maxConcurrent: cfg.Load().Preheat.MaxConcurrentImages,
		ctx:           ctx,
		cancel:        cancel,
		jobs:          make(map[daemonID]*Preheat),
	}
}

// PreheatImage starts the preheat of the image, read with the credential. A
// pending or running preheat of the same image is left as it is and the
// credential is not used; a finished one is replaced. When
// max_concurrent_images preheats are already active, it returns
// errdefs.ErrResourceExhausted.
//
//	PreheatImage ─▶ pending ─▶ running ─▶ succeeded or failed, kept 24h
//	                  │ start     │ nydusd-preheat-<chainID>.service exits
func (p *preheater) PreheatImage(ctx context.Context, image *Image, credential *PreheatCredential) error {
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
	for existingID, existingJob := range p.jobs {
		if existingJob.expired() {
			delete(p.jobs, existingID)
			continue
		}

		if !existingJob.State.finished() {
			active++
		}
	}

	if existingJob := p.jobs[id]; existingJob != nil && !existingJob.State.finished() {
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

	p.wg.Go(func() {
		defer func() {
			p.mu.Lock()
			job.blobIDs = nil
			p.mu.Unlock()
		}()

		p.runJob(p.ctx, id, image, ref, credential, job)
	})

	return nil
}

// StatPreheat returns the state of the preheat of an image from memory.
func (p *preheater) StatPreheat(chainID string) (*Preheat, error) {
	id, err := daemonIDFromChainID(chainID)
	if err != nil {
		return nil, err
	}

	preheat := p.getJob(id)
	if preheat == nil {
		return nil, fmt.Errorf("preheat %s: %w", id.ChainID(), errdefs.ErrNotFound)
	}

	return preheat, nil
}

// getJob returns a copy of the in-memory state of a preheat, or nil when
// absent or expired.
func (p *preheater) getJob(id daemonID) *Preheat {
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

	return &Preheat{
		State:       job.State,
		Blobs:       slices.Clone(job.Blobs),
		Description: job.Description,
		CreatedAt:   job.CreatedAt,
		UpdatedAt:   job.UpdatedAt,
	}
}

// listRunningBlobs returns the blob IDs of every active preheat.
func (p *preheater) listRunningBlobs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()

	var blobs []string
	for _, job := range p.jobs {
		blobs = append(blobs, job.blobIDs...)
	}

	return blobs
}

// close rejects new preheats, cancels active ones and waits for them to exit.
func (p *preheater) close() {
	p.mu.Lock()
	p.cancel()
	p.mu.Unlock()

	p.wg.Wait()
}

// runJob takes a preheat from pending to its result: it starts the unit, polls
// until it exits and records the outcome.
func (p *preheater) runJob(ctx context.Context, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential, job *Preheat) {
	cfg := p.cfg.Load()
	dir := cfg.PreheatRuntimeDir(string(id))
	if err := p.startJob(ctx, cfg, id, image, ref, credential, dir, job); err != nil {
		if ctx.Err() != nil {
			p.stopJob(ctx, cfg, id, dir)
			return
		}

		p.finishJob(ctx, id, job, dir, err)
		return
	}

	p.mu.Lock()
	job.State = PreheatStateRunning
	p.mu.Unlock()

	unit := id.PreheatUnit()
	metrics.RunningPreheatGauge.Inc()
	defer metrics.RunningPreheatGauge.Dec()
	log.G(ctx).WithField("unit", unit).Info("preheat is running")

	// The poll fails only once the snapshotter stops. A failed check counts
	// as still running: the connection to systemd is made again.
	statePath := filepath.Join(dir, preheatStateFile)
	if err := wait.PollUntilContextCancel(ctx, preheatPollInterval, false, func(ctx context.Context) (bool, error) {
		state, err := p.systemd.ActiveState(ctx, unit)
		if err == nil && state.Stopped() {
			return true, nil
		}

		progress, err := p.loadState(statePath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.G(ctx).WithError(err).WithField("unit", unit).Warn("load the state of a running preheat")
			}

			return false, nil
		}

		p.mu.Lock()
		job.Blobs = progress.Blobs
		if !progress.UpdatedAt.IsZero() {
			job.UpdatedAt = progress.UpdatedAt
		}
		p.mu.Unlock()
		return false, nil
	}); err != nil {
		p.stopJob(ctx, cfg, id, dir)
		return
	}

	p.finishJob(ctx, id, job, dir, nil)
}

// startJob prepares the runtime dir, seeds the cache, renders the config with
// the credential and starts the preheat unit.
//
//	[1] reset runtime dir (tmpfs)
//	    rm -rf & mkdir -p  <runtime_dir>/preheat/<chainID>/
//
//	[2] seed cache under gcLock
//	    <root_dir>/snapshots/<id>/fs/image/<blob>.blob.meta
//	      ─▶ link (keep existing) ─▶ <root_dir>/cache/<blob>.blob.meta
//
//	[3] render config (with credential) & start transient unit (Type=exec)
//	    Save               ─▶ <runtime_dir>/preheat/<chainID>/config.yaml
//	    StartTransientUnit ─▶ nydusd-preheat-<chainID>.service
func (p *preheater) startJob(ctx context.Context, cfg *config.Config, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential, dir string, job *Preheat) error {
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

	if err := p.linkBlobMetasToCache(cfg, layer, blobs, job); err != nil {
		return err
	}

	endpoint, err := registry.NewHosts(cfg.Registry.ConfigPath).Resolve(ref.Registry)
	if err != nil {
		return err
	}

	// The credential lives in the saved config from here on.
	nydusConfig := config.NewNydusConfig(cfg, endpoint.Addr, ref.Repository, endpoint.SkipVerify, endpoint.CACerts)
	credential.apply(nydusConfig)
	if err := nydusConfig.Save(filepath.Join(dir, "config.yaml")); err != nil {
		return err
	}

	unit, err := p.preheatUnit(cfg, id, ref, layer.snapshotBootstrapPath(), dir)
	if err != nil {
		return err
	}

	// The unit is Type=exec: its start job ends once the binary runs.
	if err := p.systemd.StartTransientUnit(ctx, unit); err != nil {
		return fmt.Errorf("%w, see journalctl -u %s", err, unit.Name)
	}

	return nil
}

// stopJob stops a canceled preheat unit and removes its runtime directory,
// including any credential on tmpfs.
func (p *preheater) stopJob(ctx context.Context, cfg *config.Config, id daemonID, dir string) {
	unit := id.PreheatUnit()
	logger := log.G(ctx).WithField("unit", unit)

	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cfg.Nydusd.MountTimeout)
	defer cancel()

	if err := p.systemd.StopUnit(stopCtx, unit); err != nil {
		logger.WithError(err).Warn("stop canceled preheat unit")

		// Wipe the credential, but keep the directory so cleanupStalePreheats
		// stops the unit on the next startup.
		configPath := filepath.Join(dir, "config.yaml")
		if removeErr := os.Remove(configPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			logger.WithError(removeErr).WithField("path", configPath).Error("remove the config of a canceled preheat, which holds its credential")
		}

		return
	}

	if err := os.RemoveAll(dir); err != nil {
		logger.WithError(err).WithField("path", dir).Error("remove the directory of a canceled preheat")
	}
}

// linkBlobMetasToCache links the layer's blob metas into the cache and records
// the job's blob IDs under gcLock, so cache GC never evicts them while the
// preheat runs.
func (p *preheater) linkBlobMetasToCache(cfg *config.Config, layer *BootstrapLayer, blobs []string, job *Preheat) error {
	p.gcLock.Lock()
	defer p.gcLock.Unlock()

	if err := layer.linkBlobMetasTo(cfg.CacheDir(), blobs); err != nil {
		return err
	}

	p.mu.Lock()
	job.blobIDs = blobs
	p.mu.Unlock()

	return nil
}

// preheatUnit returns the transient unit running a preheat. It runs in the
// daemons' slice with the limits of one daemon, and logs to the journal as a
// daemon does.
func (p *preheater) preheatUnit(cfg *config.Config, id daemonID, ref *registry.Reference, bootstrap, dir string) (*systemd.Unit, error) {
	binary, err := cfg.ResolveNydusBinary()
	if err != nil {
		return nil, err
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

// finishJob captures the final state, removes the runtime dir (including its
// credential), records blob metadata and exposes the terminal state in memory.
//
//	[1] read preheat result written by nydus preheat
//	    read     <runtime_dir>/preheat/<chainID>/state.json
//
//	[2] remove runtime dir (including credential on tmpfs)
//	    rm -rf   <runtime_dir>/preheat/<chainID>/
//
//	[3] persist blob sizes/timestamps & publish terminal job state
//	    <root_dir>/nydusd.db ◀─ UpdateBlobs (ContentLength, PreheatedAt/FailedAt)
//	    job.State            ◀─ succeeded / failed
func (p *preheater) finishJob(ctx context.Context, id daemonID, job *Preheat, dir string, startErr error) {
	unit := id.PreheatUnit()
	logger := log.G(ctx).WithField("unit", unit)

	var result Preheat
	if startErr == nil {
		if state, err := p.loadState(filepath.Join(dir, preheatStateFile)); err == nil {
			result = *state
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.WithError(err).Warn("load the state of a finished preheat")
		}
	}

	if err := os.RemoveAll(dir); err != nil {
		logger.WithError(err).WithField("path", dir).Error("remove the directory of a finished preheat, which holds its credential")
	}

	if !result.State.finished() {
		result.State = PreheatStateFailed
		result.UpdatedAt = time.Now()
		result.Description = "preheat process exited without a result, see journalctl -u " + unit
		if startErr != nil {
			result.Description = "start preheat: " + startErr.Error()
		}
	}

	p.saveBlobs(ctx, &result)

	p.mu.Lock()
	job.State = result.State
	job.Blobs = result.Blobs
	job.Description = result.Description
	job.UpdatedAt = result.UpdatedAt
	job.blobIDs = nil
	p.mu.Unlock()

	metrics.PreheatCount.Inc()
	if result.State == PreheatStateSucceeded {
		logger.Info("preheat succeeded")
		return
	}

	metrics.PreheatFailureCount.Inc()
	logger.WithField("description", result.Description).Warn("preheat failed")
}

// saveBlobs creates or updates blob metadata from a finished preheat: their
// size, and when each was downloaded completely or left unfinished by the
// failure.
func (p *preheater) saveBlobs(ctx context.Context, preheat *Preheat) {
	blobsByID := make(map[string]PreheatBlob, len(preheat.Blobs))
	ids := make([]string, 0, len(preheat.Blobs))
	for _, blob := range preheat.Blobs {
		// Blob IDs name cache files, so only sha256 digests count.
		parsedDigest, err := digest.Parse(blob.Digest)
		if err != nil || parsedDigest.Algorithm() != digest.SHA256 {
			continue
		}

		blobsByID[parsedDigest.Encoded()] = blob
		ids = append(ids, parsedDigest.Encoded())
	}

	finishedAt := preheat.UpdatedAt.UTC()
	if err := p.store.UpdateBlobs(ids, func(blob *store.Blob) {
		blob.ContentLength = blobsByID[blob.ID].ContentLength
		if blobsByID[blob.ID].IsFinished {
			blob.PreheatedAt = finishedAt
		} else {
			blob.FailedAt = finishedAt
		}

		// A daemon may have used the blob since the preheat finished.
		if finishedAt.After(blob.UpdatedAt) {
			blob.UpdatedAt = finishedAt
		}
	}); err != nil {
		log.G(ctx).WithError(err).Warn("save preheat blobs")
	}
}

// loadState loads and decodes state.json written by nydus preheat.
func (p *preheater) loadState(path string) (*Preheat, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var state Preheat
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}

	return &state, nil
}
