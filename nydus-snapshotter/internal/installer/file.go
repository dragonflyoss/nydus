/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package installer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/containerd/log"
	"github.com/opencontainers/go-digest"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/atomicfile"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/registry"
)

const (
	// temporarySuffix names the file a write goes to before it is renamed
	// into place.
	temporarySuffix = ".tmp"
)

// file is a file the installer puts on the host.
type file struct {
	// hostPath is where the file goes on the host.
	hostPath string

	// perm is the mode of the file.
	perm os.FileMode

	// src is the file of the image holding the content, read when data is
	// nil.
	src string

	// data is the content when it was validated or generated. A ConfigMap can
	// change between two reads, so a validated file is installed from the
	// bytes that were validated.
	data []byte

	// restartOnChange reports whether changing this file requires restarting
	// the snapshotter service.
	restartOnChange bool
}

// open returns the content.
func (f *file) open() (io.ReadCloser, error) {
	if f.data != nil {
		return io.NopCloser(bytes.NewReader(f.data)), nil
	}

	src, err := os.Open(f.src)
	if err != nil {
		return nil, fmt.Errorf("read source: %w", err)
	}

	return src, nil
}

// isInstalled reports whether the file at containerPath, where the DaemonSet
// mounts its host path, is a regular file with the content and the mode.
// Contents are compared by digest, so a binary is never held in memory.
func (f *file) isInstalled(containerPath string) (bool, error) {
	src, err := f.open()
	if err != nil {
		return false, err
	}
	defer src.Close()

	srcDigest, err := digest.FromReader(src)
	if err != nil {
		return false, fmt.Errorf("read source: %w", err)
	}

	dst, err := os.Open(containerPath)
	if err != nil {
		return false, nil
	}
	defer dst.Close()

	if info, err := dst.Stat(); err != nil || info.Mode() != f.perm {
		return false, nil
	}

	dstDigest, err := digest.FromReader(dst)
	return err == nil && dstDigest == srcDigest, nil
}

// write atomically writes the content to containerPath, where the DaemonSet
// mounts the file's host path, with the mode, creating its directory. The
// content goes through a temporary file beside it with a fixed name, so a file
// left by a write that died is replaced by the next write.
//
//	[1] mkdir -p <dir> & remove any stale <dst>.tmp
//	[2] create <dst>.tmp (O_EXCL) ─▶ atomicfile.Copy ─▶ <dst>
func (f *file) write(containerPath string) error {
	if err := os.MkdirAll(filepath.Dir(containerPath), 0o755); err != nil {
		return fmt.Errorf("create dir of %s: %w", containerPath, err)
	}

	src, err := f.open()
	if err != nil {
		return err
	}
	defer src.Close()

	// Remove a leftover temporary file rather than write into it, so a
	// symlink planted under that name is never followed.
	tmp := containerPath + temporarySuffix
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", tmp, err)
	}

	tmpFile, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.perm)
	if err != nil {
		return fmt.Errorf("write %s: %w", containerPath, err)
	}

	if err := atomicfile.Copy(containerPath, src, tmpFile, f.perm); err != nil {
		return fmt.Errorf("write %s: %w", containerPath, err)
	}

	return nil
}

// syncConfig copies the config files onto the host without restarting the
// snapshotter. A config.yaml change limited to the hot-reloaded keys is
// copied; any other change is left to the install of the next Pod, which also
// lays out what the changed keys point to, such as the nydusd.binary link.
func (i *Installer) syncConfig(ctx context.Context) error {
	files, err := i.configFiles()
	if err != nil {
		return err
	}

	// Leave a change that applies on restart to the next install.
	files = slices.DeleteFunc(files, func(f file) bool { return f.restartOnChange })

	// Without the switch the host keeps the certs.d it has.
	if i.cfg.Installer.Registries.Enable {
		certsFiles, err := i.certsFiles()
		if err != nil {
			return err
		}

		files = append(files, certsFiles...)
	}

	return i.installFiles(ctx, files)
}

// binaryFiles returns the binaries to install. nydus goes to the directory of
// its version, so running daemons keep the binary they started with.
func (i *Installer) binaryFiles(version string) []file {
	return []file{
		{
			hostPath: filepath.Join(nydusBinaryVersionsDir, version, filepath.Base(nydusBinary)),
			perm:     0o755,
			src:      nydusBinary,
		},
		{
			hostPath:        nydusSnapshotterBinary,
			perm:            0o755,
			src:             nydusSnapshotterBinary,
			restartOnChange: true,
		},
	}
}

// unitFiles returns the systemd unit files to install.
func (i *Installer) unitFiles() []file {
	return []file{
		{
			hostPath:        filepath.Join(unitDir, nydusSnapshotterServiceUnit),
			perm:            0o644,
			src:             filepath.Join(unitDir, nydusSnapshotterServiceUnit),
			restartOnChange: true,
		},
	}
}

// configFiles returns the config file to install, validated before anything
// touches the host so a broken ConfigMap leaves the running snapshotter
// alone. Only changes outside the hot-reloaded cgroup and nydusd.config keys
// require a restart; a missing or unparseable host config conservatively
// requires one.
func (i *Installer) configFiles() ([]file, error) {
	// Read the config file as it is now: a ConfigMap update may have changed
	// it since the installer started.
	data, err := os.ReadFile(i.cfg.Path())
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	next := config.New()
	if err := next.Parse(data); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	restartOnChange := true
	if containerPath, err := i.containerPath(config.DefaultPath); err == nil {
		current := config.New()
		if err := current.Load(containerPath); err == nil {
			restartOnChange = current.NeedsRestart(next)
		}
	}

	return []file{{
		hostPath:        config.DefaultPath,
		perm:            0o644,
		data:            data,
		restartOnChange: restartOnChange,
	}}, nil
}

// certsFiles returns the certs.d files to install, validated as configFiles
// validates config.yaml, none without a certs.d. They go to
// registry.config_path, where the snapshotter reads them. A hosts.toml is
// checked as a daemon start reads it. Files dropped from certs.d stay on the
// host, so hosts.toml baked into the node image survive.
func (i *Installer) certsFiles() ([]file, error) {
	if _, err := os.Stat(config.DefaultRegistryConfigPath); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	// A file vanishing during the walk fails it, so a certs.d read in part is
	// never installed.
	var files []file
	fsys := os.DirFS(config.DefaultRegistryConfigPath)
	if err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}

		if d.Name() == registry.HostsFile {
			if err := (&registry.Endpoint{}).Apply(data, filepath.Dir(path)); err != nil {
				return fmt.Errorf("validate %s: %w", path, err)
			}
		}

		files = append(files, file{
			hostPath: filepath.Join(i.cfg.Registry.ConfigPath, path),
			perm:     0o644,
			data:     data,
		})

		return nil
	}); err != nil {
		return nil, fmt.Errorf("walk certs.d: %w", err)
	}

	return files, nil
}

// installFiles puts files on the host, skipping those already there. The
// restart-required file is written before any of them, so a run that dies
// before restarting the service is finished by the next one.
//
//	[1] diff each file by sha256 digest & mode ─▶ changedFiles
//
//	[2] if any changed file has restartOnChange:
//	    write  /run/nydus-snapshotter/restart-required
//
//	[3] atomically write each file in changedFiles onto the host
func (i *Installer) installFiles(ctx context.Context, files []file) error {
	var changedFiles []file
	var restart bool
	for _, f := range files {
		containerPath, err := i.containerPath(f.hostPath)
		if err != nil {
			return err
		}

		installed, err := f.isInstalled(containerPath)
		if err != nil {
			return err
		}

		if !installed {
			changedFiles = append(changedFiles, f)
			restart = restart || f.restartOnChange
		}
	}

	if restart {
		if err := i.writeRestartRequiredFile(); err != nil {
			return err
		}
	}

	for _, f := range changedFiles {
		containerPath, err := i.containerPath(f.hostPath)
		if err != nil {
			return err
		}

		if err := f.write(containerPath); err != nil {
			return err
		}

		log.G(ctx).WithField("path", f.hostPath).Info("installed file")
	}

	return nil
}

// isRestartRequired reports whether the restart-required file exists.
func (i *Installer) isRestartRequired() (bool, error) {
	containerPath, err := i.containerPath(restartRequiredFile)
	if err != nil {
		return false, err
	}

	_, err = os.Lstat(containerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}

	if err != nil {
		return false, fmt.Errorf("stat %s: %w", containerPath, err)
	}

	return true, nil
}

// writeRestartRequiredFile writes the empty restart-required file.
func (i *Installer) writeRestartRequiredFile() error {
	containerPath, err := i.containerPath(restartRequiredFile)
	if err != nil {
		return err
	}

	// The file lives in the snapshotter's runtime directory, which holds
	// daemon sockets and credentials: create it private to root, as the
	// snapshotter does, when the installer is the first to need it.
	if err := os.MkdirAll(filepath.Dir(containerPath), 0o700); err != nil {
		return fmt.Errorf("create dir of %s: %w", containerPath, err)
	}

	marker := &file{
		perm: 0o644,
		data: []byte{},
	}

	return marker.write(containerPath)
}

// removeRestartRequiredFile removes the restart-required file, which may be
// absent.
func (i *Installer) removeRestartRequiredFile() error {
	containerPath, err := i.containerPath(restartRequiredFile)
	if err != nil {
		return err
	}

	if err := os.Remove(containerPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", containerPath, err)
	}

	return nil
}
