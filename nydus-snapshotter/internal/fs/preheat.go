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
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/cgroup"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/metrics"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

// PreheatState is the state of a preheat.
type PreheatState string

const (
	// PreheatStatePending is a preheat whose process is starting.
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

// isFinished reports whether the state is terminal.
func (p PreheatState) isFinished() bool {
	return p == PreheatStateSucceeded || p == PreheatStateFailed
}

const (
	// preheatStateFile is the state a preheat process rewrites.
	preheatStateFile = "state.json"

	// preheatRetention keeps a finished preheat (and failed preheat logs) long
	// enough for its state and logs to be inspected.
	preheatRetention = 24 * time.Hour
)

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
func (p *PreheatCredential) apply(cfg *config.NydusConfig) {
	if p.BearerToken != "" {
		cfg.Backend.Config.RegistryToken = p.BearerToken
		return
	}

	cfg.Backend.Config.Auth = base64.StdEncoding.EncodeToString([]byte(p.Username + ":" + p.Password))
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
// by nydus preheat, refer to the Preheat section of docs/design/nydus.md.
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

// isExpired reports whether a finished preheat is older than preheatRetention.
func (p *Preheat) isExpired() bool {
	return p.State.isFinished() && time.Since(p.UpdatedAt) > preheatRetention
}

// preheater runs up to max_concurrent_images image preheats at once.
type preheater struct {
	// cfg is the current config, swapped on reload.
	cfg *atomic.Pointer[config.Config]

	// cgroup starts and stops preheat processes.
	cgroup cgroup.Cgroup

	// pollInterval is how often a running preheat process is checked.
	pollInterval time.Duration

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
func newPreheater(cfg *atomic.Pointer[config.Config], cg cgroup.Cgroup) *preheater {
	ctx, cancel := context.WithCancel(context.Background())

	return &preheater{
		cfg:          cfg,
		cgroup:       cg,
		pollInterval: 5 * time.Second,
		ctx:          ctx,
		cancel:       cancel,
		jobs:         make(map[daemonID]*Preheat),
	}
}

// PreheatImage starts the preheat of the image, read with the credential. A
// pending or running preheat of the same image is left as it is and the
// credential is not used; a finished one is replaced. When
// max_concurrent_images preheats are already active, it returns
// errdefs.ErrResourceExhausted.
//
//	PreheatImage ─▶ pending ─▶ running ─▶ succeeded or failed, kept 24h
//	                  │ start     │ nydusd-preheat-<chainID> exits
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
		if existingJob.isExpired() {
			delete(p.jobs, existingID)
			continue
		}

		if !existingJob.State.isFinished() {
			active++
		}
	}

	if existingJob := p.jobs[id]; existingJob != nil && !existingJob.State.isFinished() {
		return nil
	}

	maxConcurrent := p.cfg.Load().Preheat.MaxConcurrentImages
	if active >= maxConcurrent {
		return fmt.Errorf("at most %d images may preheat at once: %w", maxConcurrent, errdefs.ErrResourceExhausted)
	}

	now := time.Now()
	job := &Preheat{
		State:     PreheatStatePending,
		CreatedAt: now,
		UpdatedAt: now,
	}
	p.jobs[id] = job

	p.wg.Go(func() {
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

	p.mu.Lock()
	defer p.mu.Unlock()

	job := p.jobs[id]
	if job == nil {
		return nil, fmt.Errorf("preheat %s: %w", id.ChainID(), errdefs.ErrNotFound)
	}

	if job.isExpired() {
		delete(p.jobs, id)
		return nil, fmt.Errorf("preheat %s: %w", id.ChainID(), errdefs.ErrNotFound)
	}

	return &Preheat{
		State:       job.State,
		Blobs:       slices.Clone(job.Blobs),
		Description: job.Description,
		CreatedAt:   job.CreatedAt,
		UpdatedAt:   job.UpdatedAt,
	}, nil
}

// close rejects new preheats, cancels active ones and waits for them to exit.
func (p *preheater) close() {
	p.mu.Lock()
	p.cancel()
	p.mu.Unlock()

	p.wg.Wait()
}

// runJob takes a preheat from pending to its result: it starts the process,
// polls until it exits and records the outcome.
func (p *preheater) runJob(ctx context.Context, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential, job *Preheat) {
	cfg := p.cfg.Load()
	if err := p.startJob(ctx, cfg, id, image, ref, credential); err != nil {
		if ctx.Err() != nil {
			p.stopJob(ctx, cfg, id)
			return
		}

		p.finishJob(ctx, cfg, id, job, err)
		return
	}

	p.mu.Lock()
	job.State = PreheatStateRunning
	p.mu.Unlock()

	name := id.PreheatName()
	metrics.RunningPreheatGauge.Inc()
	defer metrics.RunningPreheatGauge.Dec()
	log.G(ctx).WithField("name", name).Info("preheat is running")

	// The poll fails only once the snapshotter stops. A failed check counts
	// as still running so a transient manager error does not abort the poll.
	statePath := filepath.Join(cfg.PreheatRuntimeDir(string(id)), preheatStateFile)
	if err := wait.PollUntilContextCancel(ctx, p.pollInterval, false, func(ctx context.Context) (bool, error) {
		state, err := p.cgroup.State(ctx, name)
		if err == nil && state.IsStopped() {
			return true, nil
		}

		progress, err := p.loadState(statePath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				log.G(ctx).WithError(err).WithField("name", name).Warn("load the state of a running preheat")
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
		p.stopJob(ctx, cfg, id)
		return
	}

	p.finishJob(ctx, cfg, id, job, nil)
}

// startJob prepares the runtime and log directories, prepares the blob metas,
// renders the config with the credential and starts the preheat process.
//
//	[1] reset tmpfs runtime dir & persistent log dir (drops prior failure logs)
//	    rm -rf & mkdir -p  /run/nydus-snapshotter/preheat/a1b2c3.../
//	    rm -rf & mkdir -p  /var/lib/nydus-snapshotter/preheat/a1b2c3.../log/
//
//	[2] prepare blob metas & refresh .gc.lock mtime until nydus preheat holds the GC locks
//	    /var/lib/nydus-snapshotter/snapshots/12/fs/image/<blob>.blob.meta
//	      ─▶ link (keep existing) ─▶ /var/lib/nydus-snapshotter/cache/<blob>.blob.meta
//	    /var/lib/nydus-snapshotter/cache/<blob>.gc.lock ─▶ touch mtime
//
//	[3] render config (with credential) & start the preheat process
//	    Save         ─▶ /run/nydus-snapshotter/preheat/a1b2c3.../config.yaml
//	    cgroup.Start ─▶ nydusd-preheat-a1b2c3...
//	                    --state-file /run/nydus-snapshotter/preheat/a1b2c3.../state.json
//	                    --log-dir    /var/lib/nydus-snapshotter/preheat/a1b2c3.../log/
func (p *preheater) startJob(ctx context.Context, cfg *config.Config, id daemonID, image *Image, ref *registry.Reference, credential *PreheatCredential) error {
	runtimeDir := cfg.PreheatRuntimeDir(string(id))
	rootDir := cfg.PreheatRootDir(string(id))
	logDir := cfg.PreheatLogDir(string(id))
	for _, dir := range []string{runtimeDir, rootDir} {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("remove %s: %w", dir, err)
		}
	}

	for _, dir := range []string{runtimeDir, logDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}

	layer, err := NewBootstrapLayer(image.SnapshotFSDir)
	if err != nil {
		return err
	}

	if err := layer.prepareBlobMetas(cfg.CacheDir()); err != nil {
		return err
	}

	endpoint, err := registry.NewHosts(cfg.Registry.ConfigPath).Resolve(ref.Registry)
	if err != nil {
		return err
	}

	// The credential lives in the saved config from here on.
	nydusConfig := cfg.NewNydusConfig(endpoint.Addr, ref.Repository, endpoint.SkipVerify, endpoint.CACerts)
	credential.apply(nydusConfig)
	if err := nydusConfig.Save(filepath.Join(runtimeDir, "config.yaml")); err != nil {
		return err
	}

	process, err := p.newPreheatProcess(cfg, id, layer.snapshotBootstrapPath())
	if err != nil {
		return err
	}

	if err := p.cgroup.Start(ctx, process); err != nil {
		return fmt.Errorf("%w, see %s", err, logDir)
	}

	// Re-apply daemon cgroup limits if a config reload landed while starting.
	if current := p.cfg.Load(); current != cfg {
		resources := cgroup.NewResources(
			cgroup.WithMemoryHigh(uint64(current.Cgroup.Daemon.MemoryHigh)),
			cgroup.WithCPUs(current.Cgroup.Daemon.CPUs),
		)
		if err := p.cgroup.SetResources(ctx, process.Name, resources); err != nil {
			log.G(ctx).WithError(err).WithField("name", process.Name).Warn("re-apply cgroup limits after reload")
		}
	}

	return nil
}

// stopJob stops a canceled preheat process and removes its runtime directory,
// including any credential on tmpfs.
func (p *preheater) stopJob(ctx context.Context, cfg *config.Config, id daemonID) {
	name := id.PreheatName()
	runtimeDir := cfg.PreheatRuntimeDir(string(id))
	logger := log.G(ctx).WithField("name", name)

	stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*cgroup.StopTimeout)
	defer cancel()

	if err := p.cgroup.Stop(stopCtx, name); err != nil {
		logger.WithError(err).Warn("stop canceled preheat process")

		// Wipe the credential, but keep the directory so cleanupStale
		// stops the process on the next startup.
		configPath := filepath.Join(runtimeDir, "config.yaml")
		if removeErr := os.Remove(configPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			logger.WithError(removeErr).WithField("path", configPath).Error("remove the config of a canceled preheat, which holds its credential")
		}

		return
	}

	if err := os.RemoveAll(runtimeDir); err != nil {
		logger.WithError(err).WithField("path", runtimeDir).Error("remove the directory of a canceled preheat")
	}
}

// finishJob captures the final state, removes the runtime dir (including its
// credential), removes the logs on success and keeps failed ones until the
// next preheat of the image, and exposes the terminal state in memory.
//
//	[1] read preheat result written by nydus preheat
//	    read     /run/nydus-snapshotter/preheat/a1b2c3.../state.json
//
//	[2] remove runtime dir (including credential on tmpfs) & the exited cgroup
//	    rm -rf   /run/nydus-snapshotter/preheat/a1b2c3.../
//	    cgroup.Stop nydusd-preheat-a1b2c3...
//
//	[3] remove logs on success & publish terminal job state
//	    succeeded ─▶ rm -rf /var/lib/nydus-snapshotter/preheat/a1b2c3.../
//	    failed    ─▶ keep /var/lib/nydus-snapshotter/preheat/a1b2c3.../log/ (24h)
//	    job.State ◀─ succeeded / failed
func (p *preheater) finishJob(ctx context.Context, cfg *config.Config, id daemonID, job *Preheat, startErr error) {
	name := id.PreheatName()
	runtimeDir := cfg.PreheatRuntimeDir(string(id))
	rootDir := cfg.PreheatRootDir(string(id))
	logDir := cfg.PreheatLogDir(string(id))
	logger := log.G(ctx).WithField("name", name)

	var result Preheat
	if startErr == nil {
		if state, err := p.loadState(filepath.Join(runtimeDir, preheatStateFile)); err == nil {
			result = *state
		} else if !errors.Is(err, os.ErrNotExist) {
			logger.WithError(err).Warn("load the state of a finished preheat")
		}
	}

	if err := os.RemoveAll(runtimeDir); err != nil {
		logger.WithError(err).WithField("path", runtimeDir).Error("remove the directory of a finished preheat, which holds its credential")
	}

	if startErr == nil {
		stopCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*cgroup.StopTimeout)
		if err := p.cgroup.Stop(stopCtx, name); err != nil {
			logger.WithError(err).Warn("remove finished preheat cgroup")
		}

		cancel()
	}

	if !result.State.isFinished() {
		result.State = PreheatStateFailed
		result.UpdatedAt = time.Now()
		result.Description = "preheat process exited without a result, see " + logDir
		if startErr != nil {
			result.Description = "start preheat: " + startErr.Error()
		}
	}

	if result.State == PreheatStateSucceeded {
		if err := os.RemoveAll(rootDir); err != nil {
			logger.WithError(err).WithField("path", rootDir).Warn("remove succeeded preheat log directory")
		}
	}

	p.mu.Lock()
	job.State = result.State
	job.Blobs = result.Blobs
	job.Description = result.Description
	job.UpdatedAt = result.UpdatedAt
	p.mu.Unlock()

	metrics.PreheatCount.Inc()
	if result.State == PreheatStateSucceeded {
		metrics.PreheatDuration.Observe(float64(time.Since(job.CreatedAt).Milliseconds()))
		logger.Info("preheat succeeded")
		return
	}

	metrics.PreheatFailureCount.Inc()
	logger.WithField("description", result.Description).Warn("preheat failed")
}

// newPreheatProcess returns the cgroup.Process spec for a preheat.
func (p *preheater) newPreheatProcess(cfg *config.Config, id daemonID, bootstrap string) (*cgroup.Process, error) {
	binary, err := cfg.ResolveNydusBinary()
	if err != nil {
		return nil, err
	}

	runtimeDir := cfg.PreheatRuntimeDir(string(id))
	return cgroup.NewProcess(
		id.PreheatName(),
		[]string{
			binary, "preheat",
			"--bootstrap", bootstrap,
			"--config", filepath.Join(runtimeDir, "config.yaml"),
			"--state-file", filepath.Join(runtimeDir, preheatStateFile),
			"--log-level", cfg.Nydusd.Log.Level,
			"--log-dir", cfg.PreheatLogDir(string(id)),
			"--log-max-files", "1",
			"--console=false",
		},
		cgroup.NewResources(
			cgroup.WithMemoryHigh(uint64(cfg.Cgroup.Daemon.MemoryHigh)),
			cgroup.WithCPUs(cfg.Cgroup.Daemon.CPUs),
		),
	), nil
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

// listStates returns the state of each managed preheat process by daemon ID.
func (p *preheater) listStates(ctx context.Context) (map[daemonID]cgroup.State, error) {
	listed, err := p.cgroup.List(ctx, preheatNamePrefix)
	if err != nil {
		return nil, err
	}

	states := make(map[daemonID]cgroup.State, len(listed))
	for name, state := range listed {
		if id, ok := daemonIDFromPreheatName(name); ok {
			states[id] = state
		}
	}

	return states, nil
}

// cleanupStale stops any preheat processes a previous run left behind, removes
// their tmpfs runtime directories (including credentials), and prunes retained
// failed preheat log directories older than preheatRetention.
//
//	[1] stop leftover preheat processes
//	    listStates (nydusd-preheat-*) ─▶ cgroup.Stop
//
//	[2] remove runtime dirs (including credentials on tmpfs)
//	    rm -rf   /run/nydus-snapshotter/preheat/a1b2c3.../
//
//	[3] prune failed preheat logs past preheatRetention
//	    rm -rf   /var/lib/nydus-snapshotter/preheat/a1b2c3.../ (mtime older than 24h)
func (p *preheater) cleanupStale(ctx context.Context) {
	cfg := p.cfg.Load()
	states, err := p.listStates(ctx)
	if err != nil {
		log.G(ctx).WithError(err).Warn("list stale preheat processes")
	}

	for id := range states {
		if err := p.cgroup.Stop(ctx, id.PreheatName()); err != nil {
			log.G(ctx).WithError(err).WithField("name", id.PreheatName()).Warn("stop stale preheat process")
		}
	}

	if entries, err := os.ReadDir(cfg.PreheatRuntimesDir()); err == nil {
		for _, entry := range entries {
			if _, ok := daemonIDFromHex(entry.Name()); !ok {
				continue
			}

			path := filepath.Join(cfg.PreheatRuntimesDir(), entry.Name())
			if err := os.RemoveAll(path); err != nil {
				log.G(ctx).WithError(err).WithField("path", path).Warn("remove stale preheat runtime directory")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		log.G(ctx).WithError(err).Warn("read preheat runtime directories")
	}

	// Prune failed preheat log directories past preheatRetention so failed
	// preheats of obsolete images never leak disk space indefinitely.
	if entries, err := os.ReadDir(cfg.PreheatRootsDir()); err == nil {
		now := time.Now()
		for _, entry := range entries {
			if _, ok := daemonIDFromHex(entry.Name()); !ok {
				continue
			}

			info, err := entry.Info()
			if err != nil || now.Sub(info.ModTime()) <= preheatRetention {
				continue
			}

			path := filepath.Join(cfg.PreheatRootsDir(), entry.Name())
			if err := os.RemoveAll(path); err != nil {
				log.G(ctx).WithError(err).WithField("path", path).Warn("remove expired preheat log directory")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		log.G(ctx).WithError(err).Warn("read preheat root directories")
	}
}
