/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package driver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

// fuseDriver mounts an image with nydus fuse, refer to the Fuse section of
// docs/design/nydus.md.
type fuseDriver struct{}

// Args returns the daemon's arguments after the nydus binary.
func (f *fuseDriver) Args(opts Options) []string {
	return []string{
		"fuse",
		"--bootstrap", opts.BootstrapPath,
		"--config", opts.ConfigPath,
		"--mountpoint", opts.Mountpoint,
		"--apiserver", "unix://" + opts.SocketPath,
		"--log-level", opts.LogLevel,
		"--log-dir", opts.LogDir,
		"--log-max-files", "1",
		"--console=false",
		"--fsname", opts.FSName,
	}
}

// Mounted returns those of the mountpoints that are mounted with FUSE, reading
// mountinfo once. mountinfo lists resolved paths, so each mountpoint's parent
// is resolved first; never the mountpoint itself, whose lstat fails or hangs
// on a dead FUSE server. A mountpoint whose parent is gone is not mounted.
func (f *fuseDriver) Mounted(mountpoints ...string) (map[string]struct{}, error) {
	resolved := make(map[string]string, len(mountpoints))
	for _, mountpoint := range mountpoints {
		parent, err := filepath.EvalSymlinks(filepath.Dir(mountpoint))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}

		if err != nil {
			return nil, fmt.Errorf("resolve mountpoint: %w", err)
		}

		resolved[filepath.Join(parent, filepath.Base(mountpoint))] = mountpoint
	}

	if len(resolved) == 0 {
		return map[string]struct{}{}, nil
	}

	found := make(map[string]struct{}, len(resolved))
	mounts, err := mountinfo.GetMounts(func(info *mountinfo.Info) (skip, stop bool) {
		_, ok := resolved[info.Mountpoint]
		fuse := info.FSType == "fuse" || strings.HasPrefix(info.FSType, "fuse.")
		if !ok || !fuse {
			return true, false
		}

		found[info.Mountpoint] = struct{}{}
		return false, len(found) == len(resolved)
	})
	if err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}

	mounted := make(map[string]struct{}, len(mounts))
	for _, mount := range mounts {
		mounted[resolved[mount.Mountpoint]] = struct{}{}
	}

	return mounted, nil
}

// Unmount detaches what a mount left behind once the daemon stopped, a stale
// mount included; an absent mount is not an error. A lazy detach never blocks
// on a dead FUSE server.
func (f *fuseDriver) Unmount(mountpoint string) error {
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
