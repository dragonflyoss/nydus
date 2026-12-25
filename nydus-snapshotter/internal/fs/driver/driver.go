/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//go:generate mockgen -destination mocks/driver_mock.go -source driver.go -package mocks

// Package driver implements nydus mount drivers.
package driver

import (
	"fmt"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

// Options are the daemon parameters needed to build mount driver arguments.
type Options struct {
	// BootstrapPath is the path to the daemon's image.boot.
	BootstrapPath string

	// ConfigPath is the path to the daemon's rendered config.yaml.
	ConfigPath string

	// Mountpoint is the target mount directory.
	Mountpoint string

	// SocketPath is the daemon API unix socket path.
	SocketPath string

	// LogLevel is the daemon log level.
	LogLevel string

	// LogDir is the daemon log directory.
	LogDir string

	// FSName is the filesystem source name shown in mountinfo.
	FSName string

	// ExportDir is the FUSE export directory of the fileio driver, where the
	// flattened image file is served.
	ExportDir string

	// EROFSMountOptions is the extra EROFS mount option list of the fileio and
	// fanotify drivers; empty means the daemon's defaults.
	EROFSMountOptions string
}

// Driver is how a v3 daemon mounts an image, the seam where further nydus
// mount modes plug in; fuse, fileio and fanotify are implemented.
type Driver interface {
	// Args returns the daemon's arguments after the nydus binary.
	Args(opts Options) []string

	// Mounted returns those of the mountpoints that are mounted, reading the
	// mount table once.
	Mounted(mountpoints ...string) (map[string]struct{}, error)

	// Unmount detaches what a mount left behind once the daemon stopped,
	// a stale mount included; an absent mount is not an error.
	Unmount(mountpoint string) error
}

// New returns the driver of a name.
func New(name string) (Driver, error) {
	switch name {
	case config.DriverFUSE:
		return &fuseDriver{}, nil
	case config.DriverFileio:
		return &fileioDriver{}, nil
	case config.DriverFanotify:
		return &fanotifyDriver{}, nil
	default:
		return nil, fmt.Errorf("unsupported driver %q", name)
	}
}
