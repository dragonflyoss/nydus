/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/store"
)

const (
	mockFuseFSType = "fuse"
)

func TestFuseDriver_Args(t *testing.T) {
	tests := []struct {
		name   string
		daemon *nydusDaemon
		expect func(t *testing.T, args []string)
	}{
		{
			name: "nydus fuse arguments",
			daemon: &nydusDaemon{
				record: &store.Daemon{
					BootstrapPath: "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
					Mountpoint:    "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
					SocketPath:    "/run/nydus-snapshotter/nydusd/ab.sock",
				},
				configPath: "/run/nydus-snapshotter/nydusd/ab/config.yaml",
				logLevel:   "debug",
				id:         "abcdef0123456789",
			},
			expect: func(t *testing.T, args []string) {
				assert := assert.New(t)
				assert.Equal([]string{
					"fuse",
					"--bootstrap", "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
					"--config", "/run/nydus-snapshotter/nydusd/ab/config.yaml",
					"--mountpoint", "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
					"--apiserver", "unix:///run/nydus-snapshotter/nydusd/ab.sock",
					"--log-level", "debug",
					"--log-journald",
					"--fsname", "nydus-abcdef012345",
				}, args)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, (&fuseDriver{}).Args(tc.daemon))
		})
	}
}

func TestFuseDriver_Mounted(t *testing.T) {
	tests := []struct {
		name    string
		fstype  string
		mounts  int
		symlink bool
		missing bool
		expect  func(t *testing.T, mounted bool, err error)
	}{
		{
			name:   "fuse mount",
			fstype: mockFuseFSType,
			mounts: 1,
			expect: func(t *testing.T, mounted bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(mounted)
			},
		},
		{
			name:    "fuse mount under a symlinked root",
			fstype:  mockFuseFSType,
			mounts:  1,
			symlink: true,
			expect: func(t *testing.T, mounted bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.True(mounted)
			},
		},
		{
			name: "plain directory",
			expect: func(t *testing.T, mounted bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(mounted)
			},
		},
		{
			name:   "mount of another file system",
			fstype: "tmpfs",
			mounts: 1,
			expect: func(t *testing.T, mounted bool, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.False(mounted)
			},
		},
		{
			name:    "mountpoint whose dir does not exist",
			missing: true,
			expect: func(t *testing.T, mounted bool, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "resolve mountpoint")
				assert.ErrorIs(err, os.ErrNotExist)
				assert.False(mounted)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mountpoint := filepath.Join(t.TempDir(), "mnt")
			assert.NoError(t, os.MkdirAll(mountpoint, 0o700))
			if tc.mounts > 0 && os.Geteuid() != 0 {
				t.Skip("mounts as root")
			}

			for range tc.mounts {
				switch tc.fstype {
				case mockFuseFSType:
					fuse, err := os.OpenFile("/dev/fuse", os.O_RDWR, 0)
					if err != nil {
						t.Skipf("open /dev/fuse: %v", err)
					}
					t.Cleanup(func() { fuse.Close() })

					options := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", fuse.Fd())
					assert.NoError(t, unix.Mount("nydus-test", mountpoint, "fuse.nydus-test", 0, options))
				default:
					err := unix.Mount("tmpfs", mountpoint, "tmpfs", 0, "")
					if errors.Is(err, unix.EPERM) {
						t.Skip("mounts with CAP_SYS_ADMIN")
					}

					assert.NoError(t, err)
				}
			}

			t.Cleanup(func() {
				for {
					if err := unix.Unmount(mountpoint, unix.MNT_DETACH); err != nil {
						return
					}
				}
			})

			d := &nydusDaemon{record: &store.Daemon{Mountpoint: mountpoint}}
			if tc.symlink {
				link := filepath.Join(t.TempDir(), "root")
				assert.NoError(t, os.Symlink(filepath.Dir(d.record.Mountpoint), link))
				d.record.Mountpoint = filepath.Join(link, filepath.Base(d.record.Mountpoint))
			}

			if tc.missing {
				d.record.Mountpoint = filepath.Join(d.record.Mountpoint, "missing", "mnt")
			}

			mounted, err := (&fuseDriver{}).Mounted(d)
			tc.expect(t, mounted, err)
		})
	}
}

func TestFuseDriver_Unmount(t *testing.T) {
	tests := []struct {
		name    string
		fstype  string
		mounts  int
		missing bool
		tooLong bool
		expect  func(t *testing.T, d *nydusDaemon, err error)
	}{
		{
			name: "nothing mounted",
			expect: func(t *testing.T, d *nydusDaemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:    "missing mountpoint",
			missing: true,
			expect: func(t *testing.T, d *nydusDaemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "detach a fuse mount without a server",
			fstype: mockFuseFSType,
			mounts: 1,
			expect: func(t *testing.T, d *nydusDaemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				mounted, err := (&fuseDriver{}).Mounted(d)
				assert.NoError(err)
				assert.False(mounted)
			},
		},
		{
			name:   "detach stacked mounts",
			fstype: "tmpfs",
			mounts: 2,
			expect: func(t *testing.T, d *nydusDaemon, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				mounted, err := mountinfo.Mounted(d.record.Mountpoint)
				assert.NoError(err)
				assert.False(mounted)
			},
		},
		{
			name:    "mountpoint that is no path",
			tooLong: true,
			expect: func(t *testing.T, d *nydusDaemon, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "unmount ")
				assert.ErrorIs(err, unix.ENAMETOOLONG)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mountpoint := filepath.Join(t.TempDir(), "mnt")
			assert.NoError(t, os.MkdirAll(mountpoint, 0o700))
			if tc.mounts > 0 && os.Geteuid() != 0 {
				t.Skip("mounts as root")
			}

			for range tc.mounts {
				switch tc.fstype {
				case mockFuseFSType:
					fuse, err := os.OpenFile("/dev/fuse", os.O_RDWR, 0)
					if err != nil {
						t.Skipf("open /dev/fuse: %v", err)
					}
					t.Cleanup(func() { fuse.Close() })

					options := fmt.Sprintf("fd=%d,rootmode=40000,user_id=0,group_id=0", fuse.Fd())
					assert.NoError(t, unix.Mount("nydus-test", mountpoint, "fuse.nydus-test", 0, options))
				default:
					err := unix.Mount("tmpfs", mountpoint, "tmpfs", 0, "")
					if errors.Is(err, unix.EPERM) {
						t.Skip("mounts with CAP_SYS_ADMIN")
					}

					assert.NoError(t, err)
				}
			}

			t.Cleanup(func() {
				for {
					if err := unix.Unmount(mountpoint, unix.MNT_DETACH); err != nil {
						return
					}
				}
			})

			d := &nydusDaemon{record: &store.Daemon{Mountpoint: mountpoint}}
			if tc.missing {
				assert.NoError(t, os.Remove(d.record.Mountpoint))
			}

			if tc.tooLong {
				d.record.Mountpoint = filepath.Join(d.record.Mountpoint, strings.Repeat("a", unix.PathMax))
			}

			tc.expect(t, d, (&fuseDriver{}).Unmount(d))
		})
	}
}
