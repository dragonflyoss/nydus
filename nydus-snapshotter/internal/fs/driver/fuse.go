/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package driver

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

// fuseDriver mounts an image with nydus fuse, refer to the Fuse section of
// docs/nydus.md.
type fuseDriver struct{}

// Name returns the driver name a daemon's record holds.
func (*fuseDriver) Name() string {
	return config.DriverFUSE
}

// Args returns the daemon's arguments after the nydus binary.
func (*fuseDriver) Args(opts Options) []string {
	return []string{
		"fuse",
		"--bootstrap", opts.BootstrapPath,
		"--config", opts.ConfigPath,
		"--mountpoint", opts.Mountpoint,
		"--apiserver", "unix://" + opts.SocketPath,
		"--log-level", opts.LogLevel,
		"--log-journald",
		"--fsname", opts.FSName,
	}
}

// Mounted reports whether mountpoint is mounted with FUSE. mountinfo lists
// resolved paths, so the mountpoint's parent is resolved first; never the
// mountpoint itself, whose lstat fails or hangs on a dead FUSE server.
func (*fuseDriver) Mounted(mountpoint string) (bool, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(mountpoint))
	if err != nil {
		return false, fmt.Errorf("resolve mountpoint: %w", err)
	}

	resolvedMountpoint := filepath.Join(parent, filepath.Base(mountpoint))
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter(resolvedMountpoint))
	if err != nil {
		return false, fmt.Errorf("read mountinfo: %w", err)
	}

	for _, mount := range mounts {
		if mount.FSType == "fuse" || strings.HasPrefix(mount.FSType, "fuse.") {
			return true, nil
		}
	}

	return false, nil
}

// Unmount detaches what a mount left behind once the daemon stopped, a stale
// mount included; an absent mount is not an error. A lazy detach never blocks
// on a dead FUSE server.
func (*fuseDriver) Unmount(mountpoint string) error {
	// Detach every stacked mount, until none is left.
	for {
		err := unix.Unmount(mountpoint, unix.MNT_DETACH)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return nil
		}

		if err != nil {
			return fmt.Errorf("unmount %s: %w", mountpoint, err)
		}
	}
}
