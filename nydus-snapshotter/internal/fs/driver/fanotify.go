/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package driver

// fanotifyDriver mounts an image with nydus fanotify: a multi-device EROFS is
// served on demand through FAN_PRE_ACCESS pre-content hooks over sparse cache
// files, refer to the Fanotify section of docs/design/nydus.md.
type fanotifyDriver struct{}

// Args returns the daemon's arguments after the nydus binary.
func (d *fanotifyDriver) Args(opts Options) []string {
	args := []string{
		"fanotify",
		"--bootstrap", opts.BootstrapPath,
		"--config", opts.ConfigPath,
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
func (d *fanotifyDriver) Mounted(mountpoints ...string) (map[string]struct{}, error) {
	return erofsMountpoints(mountpoints...)
}

// Unmount detaches the EROFS mount the daemon left behind, a stale mount
// included; an absent mount is not an error.
func (d *fanotifyDriver) Unmount(mountpoint string) error {
	return unmountDetach(mountpoint)
}
