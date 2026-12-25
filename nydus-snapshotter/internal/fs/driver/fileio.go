/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package driver

import (
	"path/filepath"
)

// fileioDriver mounts an image with nydus fileio: the flattened image is
// exported as one file over FUSE and mounted as file-backed EROFS, refer to
// the Fileio section of docs/design/nydus.md.
type fileioDriver struct{}

// Args returns the daemon's arguments after the nydus binary.
func (d *fileioDriver) Args(opts Options) []string {
	args := []string{
		"fileio",
		"--bootstrap", opts.BootstrapPath,
		"--config", opts.ConfigPath,
		"--export-dir", opts.ExportDir,
		"--mountpoint", opts.Mountpoint,
		"--apiserver", "unix://" + opts.SocketPath,
		"--log-level", opts.LogLevel,
		"--log-dir", opts.LogDir,
		"--log-max-files", "1",
		"--console=false",
	}

	return appendEROFSMountOptions(args, opts.EROFSMountOptions)
}

// Mounted returns those of the mountpoints that are mounted as EROFS.
func (d *fileioDriver) Mounted(mountpoints ...string) (map[string]struct{}, error) {
	return erofsMountpoints(mountpoints...)
}

// Unmount detaches the EROFS mount and the FUSE export the daemon left behind,
// a stale mount included; an absent mount is not an error.
func (d *fileioDriver) Unmount(mountpoint string) error {
	if err := unmountDetach(mountpoint); err != nil {
		return err
	}

	// The export is mounted at <rootDir>/export, a sibling of <rootDir>/mnt.
	return unmountDetach(filepath.Join(filepath.Dir(mountpoint), "export"))
}
