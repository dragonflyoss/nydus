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
	"testing"

	"github.com/moby/sys/mountinfo"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

const (
	mockFuseFSType = "fuse"
)

func TestFuseDriver_Args(t *testing.T) {
	tests := []struct {
		name   string
		opts   Options
		expect func(t *testing.T, args []string)
	}{
		{
			name: "nydus fuse arguments",
			opts: Options{
				BootstrapPath: "/var/lib/nydus-snapshotter/nydusd/ab/image.boot",
				ConfigPath:    "/run/nydus-snapshotter/nydusd/ab/config.yaml",
				Mountpoint:    "/var/lib/nydus-snapshotter/nydusd/ab/mnt",
				SocketPath:    "/run/nydus-snapshotter/nydusd/ab.sock",
				LogLevel:      "debug",
				LogDir:        "/var/lib/nydus-snapshotter/nydusd/ab/log",
				FSName:        "nydus-abcdef012345",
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
					"--log-dir", "/var/lib/nydus-snapshotter/nydusd/ab/log",
					"--log-max-files", "1",
					"--console=false",
					"--fsname", "nydus-abcdef012345",
				}, args)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, (&fuseDriver{}).Args(tc.opts))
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
		notDir  bool
		expect  func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error)
	}{
		{
			name:   "fuse mount",
			fstype: mockFuseFSType,
			mounts: 1,
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]struct{}{mountpoint: {}}, mounted)
			},
		},
		{
			name:    "fuse mount under a symlinked root",
			fstype:  mockFuseFSType,
			mounts:  1,
			symlink: true,
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(map[string]struct{}{mountpoint: {}}, mounted)
			},
		},
		{
			name: "plain directory",
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(mounted)
			},
		},
		{
			name:   "mount of another file system",
			fstype: "tmpfs",
			mounts: 1,
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(mounted)
			},
		},
		{
			name:    "mountpoint whose dir does not exist",
			missing: true,
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(mounted)
			},
		},
		{
			name:   "mountpoint below a file",
			notDir: true,
			expect: func(t *testing.T, mountpoint string, mounted map[string]struct{}, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "resolve mountpoint")
				assert.ErrorIs(err, unix.ENOTDIR)
				assert.Nil(mounted)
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

			if tc.symlink {
				link := filepath.Join(t.TempDir(), "root")
				assert.NoError(t, os.Symlink(filepath.Dir(mountpoint), link))
				mountpoint = filepath.Join(link, filepath.Base(mountpoint))
			}

			if tc.missing {
				mountpoint = filepath.Join(mountpoint, "missing", "mnt")
			}

			if tc.notDir {
				file := filepath.Join(t.TempDir(), "file")
				assert.NoError(t, os.WriteFile(file, nil, 0o600))
				mountpoint = filepath.Join(file, "dir", "mnt")
			}

			other := filepath.Join(t.TempDir(), "mnt")
			assert.NoError(t, os.MkdirAll(other, 0o700))
			mounted, err := (&fuseDriver{}).Mounted(mountpoint, other)
			tc.expect(t, mountpoint, mounted, err)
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
		expect  func(t *testing.T, mountpoint string, err error)
	}{
		{
			name: "nothing mounted",
			expect: func(t *testing.T, mountpoint string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:    "missing mountpoint",
			missing: true,
			expect: func(t *testing.T, mountpoint string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
			},
		},
		{
			name:   "detach a fuse mount without a server",
			fstype: mockFuseFSType,
			mounts: 1,
			expect: func(t *testing.T, mountpoint string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				mounted, err := (&fuseDriver{}).Mounted(mountpoint)
				assert.NoError(err)
				assert.Empty(mounted)
			},
		},
		{
			name:   "detach stacked mounts",
			fstype: "tmpfs",
			mounts: 2,
			expect: func(t *testing.T, mountpoint string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				mounted, err := mountinfo.Mounted(mountpoint)
				assert.NoError(err)
				assert.False(mounted)
			},
		},
		{
			name:    "mountpoint that is no path",
			tooLong: true,
			expect: func(t *testing.T, mountpoint string, err error) {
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

			if tc.missing {
				assert.NoError(t, os.Remove(mountpoint))
			}

			if tc.tooLong {
				mountpoint = filepath.Join(mountpoint, strings.Repeat("a", unix.PathMax))
			}

			tc.expect(t, mountpoint, (&fuseDriver{}).Unmount(mountpoint))
		})
	}
}
