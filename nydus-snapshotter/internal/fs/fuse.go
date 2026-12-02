/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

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
func (*fuseDriver) Args(daemon *nydusDaemon) []string {
	record := daemon.record
	return []string{
		"fuse",
		"--bootstrap", record.BootstrapPath,
		"--config", daemon.configPath,
		"--mountpoint", record.Mountpoint,
		"--apiserver", "unix://" + record.SocketPath,
		"--log-level", daemon.logLevel,
		"--log-journald",
		"--fsname", "nydus-" + daemon.id.Short(),
	}
}

// Mounted reports whether the daemon's mount is in place. mountinfo lists
// resolved paths, so the mountpoint's parent is resolved first; never the
// mountpoint itself, whose lstat fails or hangs on a dead FUSE server.
func (*fuseDriver) Mounted(daemon *nydusDaemon) (bool, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(daemon.record.Mountpoint))
	if err != nil {
		return false, fmt.Errorf("resolve mountpoint: %w", err)
	}

	mountpoint := filepath.Join(parent, filepath.Base(daemon.record.Mountpoint))
	mounts, err := mountinfo.GetMounts(mountinfo.SingleEntryFilter(mountpoint))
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

// Unmount detaches what the daemon's mount left behind once the daemon
// stopped, a stale mount included; an absent mount is not an error. A lazy
// detach never blocks on a dead FUSE server.
func (*fuseDriver) Unmount(daemon *nydusDaemon) error {
	// Detach every stacked mount, until none is left.
	for {
		err := unix.Unmount(daemon.record.Mountpoint, unix.MNT_DETACH)
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return nil
		}

		if err != nil {
			return fmt.Errorf("unmount %s: %w", daemon.record.Mountpoint, err)
		}
	}
}
