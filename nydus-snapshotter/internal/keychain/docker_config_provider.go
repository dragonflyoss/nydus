/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/containerd/log"
)

// defaultDockerConfigPaths are kubelet's docker config.json search paths for
// a root process, its root directory, $HOME/.docker and /.docker, without the
// working directory kubelet also searches, which means nothing to a service.
var defaultDockerConfigPaths = []string{
	"/var/lib/kubelet/config.json",
	"/root/.docker/config.json",
	"/.docker/config.json",
}

// dockerConfigFile is a docker config.json as it was read.
type dockerConfigFile struct {
	// path is the file.
	path string

	// size is the size of the file when it was read.
	size int64

	// keyring indexes the auths of the file.
	keyring *keyring

	// modTime is the modification time of the file when it was read.
	modTime time.Time
}

// dockerConfigProvider provides the credentials of a docker config.json.
type dockerConfigProvider struct {
	// paths are the files searched, the first one that reads is used.
	paths []string

	// last is the file read last.
	last atomic.Pointer[dockerConfigFile]
}

// newDockerConfigProvider returns a provider reading the docker config at
// path or, when empty, the first one found in kubelet's search paths.
func newDockerConfigProvider(path string) *dockerConfigProvider {
	paths := defaultDockerConfigPaths
	if path != "" {
		paths = []string{path}
	}

	return &dockerConfigProvider{paths: paths}
}

// lookup returns the credentials matching target, or nil without an error when
// no docker config file exists.
func (d *dockerConfigProvider) lookup(ctx context.Context, target registryKey) ([]credential, error) {
	keyring, err := d.load(ctx)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	return keyring.lookup(target), nil
}

// load returns the keyring of the first existing file in paths, read again
// only when its modification time or size changed. The file read last keeps
// its keyring on read or parse failure, as it was most likely caught half
// written. It returns os.ErrNotExist when none of the search paths exist.
func (d *dockerConfigProvider) load(ctx context.Context) (*keyring, error) {
	for _, path := range d.paths {
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, err
		}

		if info.IsDir() {
			return nil, fmt.Errorf("docker config %q is a directory", path)
		}

		last := d.last.Load()
		if last != nil && last.path != path {
			last = nil
		}

		if last != nil && last.modTime.Equal(info.ModTime()) && last.size == info.Size() {
			return last.keyring, nil
		}

		file, err := d.read(ctx, path)
		if err != nil {
			if last != nil {
				log.G(ctx).WithError(err).WithField("path", path).Warn("keep last valid docker config")
				return last.keyring, nil
			}

			return nil, err
		}

		d.last.Store(file)
		return file.keyring, nil
	}

	d.last.Store(nil)

	return nil, os.ErrNotExist
}

// read reads and indexes the auths of a docker config.json.
func (d *dockerConfigProvider) read(ctx context.Context, path string) (*dockerConfigFile, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}

	data, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}

	var cfg dockerConfigJSON
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse docker config %q: %w", path, err)
	}

	if cfg.CredsStore != "" || len(cfg.CredHelpers) > 0 {
		log.G(ctx).WithField("path", path).Warn("docker config credsStore and credHelpers are unsupported, only auths are read")
	}

	keyring := newKeyring()
	keyring.add(path, cfg.Auths)

	return &dockerConfigFile{
		path:    path,
		size:    info.Size(),
		keyring: keyring,
		modTime: info.ModTime(),
	}, nil
}
