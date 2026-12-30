/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package driver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestFanotifyDriver_Args(t *testing.T) {
	opts := Options{
		BootstrapPath: "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		ConfigPath:    "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		Mountpoint:    "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		SocketPath:    "/run/nydus-snapshotter/nydusd/ab.sock",
		LogLevel:      "debug",
		LogDir:        "/var/lib/nydus-snapshotter/nydusd/ab/log",
	}

	assert.Equal(t, []string{
		"fanotify",
		"--bootstrap", "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		"--config", "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		"--mountpoint", "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		"--apiserver", "unix:///run/nydus-snapshotter/nydusd/ab.sock",
		"--log-level", "debug",
		"--log-dir", "/var/lib/nydus-snapshotter/nydusd/ab/log",
		"--log-max-files", "1",
		"--console=false",
	}, (&fanotifyDriver{}).Args(opts))

	opts.EROFSMountOptions = "directio"
	assert.Equal(t, []string{
		"fanotify",
		"--bootstrap", "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		"--config", "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		"--mountpoint", "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		"--apiserver", "unix:///run/nydus-snapshotter/nydusd/ab.sock",
		"--log-level", "debug",
		"--log-dir", "/var/lib/nydus-snapshotter/nydusd/ab/log",
		"--log-max-files", "1",
		"--console=false",
		"--erofs-mount-options", "directio",
	}, (&fanotifyDriver{}).Args(opts))
}

func TestFanotifyDriver_MountedAndUnmount(t *testing.T) {
	mountpoint := filepath.Join(t.TempDir(), "mnt")
	assert.NoError(t, os.MkdirAll(mountpoint, 0o700))

	mounted, err := (&fanotifyDriver{}).Mounted(mountpoint)
	assert.NoError(t, err)
	assert.Empty(t, mounted)

	assert.NoError(t, (&fanotifyDriver{}).Unmount(mountpoint))
}
