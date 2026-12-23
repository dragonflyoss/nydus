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

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

// erofsMountpoints returns those of the mountpoints that are mounted as EROFS,
// reading mountinfo once. Both the fileio and the fanotify driver mount an
// in-kernel EROFS. mountinfo lists resolved paths, so each mountpoint's parent
// is resolved first; never the mountpoint itself, whose lstat may block on a
// dead FUSE export. A mountpoint whose parent is gone is not mounted.
func erofsMountpoints(mountpoints ...string) (map[string]struct{}, error) {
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
		if !ok || info.FSType != "erofs" {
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

// unmountDetach detaches every stacked mount at mountpoint lazily, until none
// is left; an absent mount is not an error. A lazy detach never blocks on a
// dead FUSE server.
func unmountDetach(mountpoint string) error {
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

// appendEROFSMountOptions appends --erofs-mount-options only when the admin
// configured some, so a daemon without them keeps its default mount options.
func appendEROFSMountOptions(args []string, options string) []string {
	if options == "" {
		return args
	}

	return append(args, "--erofs-mount-options", options)
}
