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

func TestFileioDriver_Args(t *testing.T) {
	opts := Options{
		BootstrapPath: "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		ConfigPath:    "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		Mountpoint:    "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		SocketPath:    "/run/nydus-snapshotter/nydusd/ab.sock",
		LogLevel:      "debug",
		LogDir:        "/var/lib/nydus-snapshotter/nydusd/ab/log",
		ExportDir:     "/var/lib/nydus-snapshotter/nydusd/ab/export",
	}

	assert.Equal(t, []string{
		"fileio",
		"--bootstrap", "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		"--config", "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		"--export-dir", "/var/lib/nydus-snapshotter/nydusd/ab/export",
		"--mountpoint", "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		"--apiserver", "unix:///run/nydus-snapshotter/nydusd/ab.sock",
		"--log-level", "debug",
		"--log-dir", "/var/lib/nydus-snapshotter/nydusd/ab/log",
		"--log-max-files", "1",
		"--console=false",
	}, (&fileioDriver{}).Args(opts))

	opts.EROFSMountOptions = "inode_share,domain_id=example"
	assert.Equal(t, []string{
		"fileio",
		"--bootstrap", "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
		"--config", "/run/nydus-snapshotter/nydusd/ab/config.yaml",
		"--export-dir", "/var/lib/nydus-snapshotter/nydusd/ab/export",
		"--mountpoint", "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
		"--apiserver", "unix:///run/nydus-snapshotter/nydusd/ab.sock",
		"--log-level", "debug",
		"--log-dir", "/var/lib/nydus-snapshotter/nydusd/ab/log",
		"--log-max-files", "1",
		"--console=false",
		"--erofs-mount-options", "inode_share,domain_id=example",
	}, (&fileioDriver{}).Args(opts))
}

func TestFileioDriver_MountedAndUnmount(t *testing.T) {
	rootDir := t.TempDir()
	mountpoint := filepath.Join(rootDir, "mnt")
	assert.NoError(t, os.MkdirAll(mountpoint, 0o700))
	exportDir := filepath.Join(rootDir, "export")
	assert.NoError(t, os.MkdirAll(exportDir, 0o700))

	mounted, err := (&fileioDriver{}).Mounted(mountpoint)
	assert.NoError(t, err)
	assert.Empty(t, mounted)

	assert.NoError(t, (&fileioDriver{}).Unmount(mountpoint))
	assert.NoError(t, (&fileioDriver{}).Unmount(filepath.Join(rootDir, "missing")))
}
