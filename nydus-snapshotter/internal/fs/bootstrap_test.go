/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"

	"github.com/dragonflyoss/nydus/nydus-snapshotter/internal/config"
)

var (
	mockLayerFS = fstest.MapFS{
		"image/" + bootstrapFile: {Data: []byte(bootstrapFile), Mode: 0o644},
	}
)

func TestBootstrapLayer_Blobs(t *testing.T) {
	tests := []struct {
		name    string
		files   []string
		hostDir bool
		prepare func(t *testing.T, fsDir string)
		expect  func(t *testing.T, blobs []string, err error)
	}{
		{
			name:    "image dir linked to a host dir",
			hostDir: true,
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Empty(blobs)
			},
		},
		{
			name:  "list blob metas",
			files: []string{bootstrapFile, mockBlobID + config.CacheBlobMetaSuffix, mockOtherBlobID + config.CacheBlobMetaSuffix},
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal([]string{mockBlobID, mockOtherBlobID}, blobs)
			},
		},
		{
			name:  "skip names that are no blob id",
			files: []string{bootstrapFile, "aaaa" + config.CacheBlobMetaSuffix, "..%2f" + mockBlobID + config.CacheBlobMetaSuffix, strings.ToUpper(mockBlobID) + config.CacheBlobMetaSuffix},
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
		{
			name: "missing image dir",
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Empty(blobs)
			},
		},
		{
			name: "image dir that links to itself",
			prepare: func(t *testing.T, fsDir string) {
				assert.NoError(t, os.Symlink("image", filepath.Join(fsDir, "image")))
			},
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "resolve image dir")
				assert.Empty(blobs)
			},
		},
		{
			name: "skip a directory named as a blob meta",
			prepare: func(t *testing.T, fsDir string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(fsDir, "image", mockBlobID+config.CacheBlobMetaSuffix), 0o755))
				assert.NoError(t, os.WriteFile(filepath.Join(fsDir, "image", bootstrapFile), nil, 0o644))
			},
			expect: func(t *testing.T, blobs []string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Empty(blobs)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsDir := t.TempDir()
			for _, name := range tc.files {
				assert.NoError(t, os.MkdirAll(filepath.Join(fsDir, "image"), 0o755))
				assert.NoError(t, os.WriteFile(filepath.Join(fsDir, "image", name), []byte(name), 0o644))
			}

			if tc.hostDir {
				hostDir := t.TempDir()
				assert.NoError(t, os.CopyFS(hostDir, fstest.MapFS{"image/host.blob.meta": {Data: []byte("host.blob.meta"), Mode: 0o644}}))
				assert.NoError(t, os.Symlink(filepath.Join(hostDir, "image"), filepath.Join(fsDir, "image")))
			}

			if tc.prepare != nil {
				tc.prepare(t, fsDir)
			}

			layer, err := NewBootstrapLayer(fsDir)
			var blobs []string
			if err == nil {
				blobs, err = layer.Blobs()
			}
			tc.expect(t, blobs, err)
		})
	}
}

func TestNewBootstrapLayer(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, fsDir string)
		expect  func(t *testing.T, fsDir, path string, err error)
	}{
		{
			name: "path of the bootstrap",
			prepare: func(t *testing.T, fsDir string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(fsDir, "image"), 0o755))
				assert.NoError(t, os.WriteFile(filepath.Join(fsDir, "image", bootstrapFile), nil, 0o644))
			},
			expect: func(t *testing.T, fsDir, path string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(filepath.Join(fsDir, "image", bootstrapFile), path)
			},
		},
		{
			name:    "layer without a bootstrap",
			prepare: func(t *testing.T, fsDir string) {},
			expect: func(t *testing.T, fsDir, path string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.Empty(path)
			},
		},
		{
			name: "bootstrap that is a symlink",
			prepare: func(t *testing.T, fsDir string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(fsDir, "image"), 0o755))
				assert.NoError(t, os.Symlink("/etc/shadow", filepath.Join(fsDir, "image", bootstrapFile)))
			},
			expect: func(t *testing.T, fsDir, path string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.Empty(path)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsDir := t.TempDir()
			tc.prepare(t, fsDir)
			layer, err := NewBootstrapLayer(fsDir)
			var path string
			if err == nil {
				path = layer.snapshotBootstrapPath()
			}
			tc.expect(t, fsDir, path, err)
		})
	}
}

func TestBootstrapLayer_linkBootstrapTo(t *testing.T) {
	tests := []struct {
		name        string
		existed     bool
		symlink     bool
		crossDevice bool
		prepare     func(t *testing.T, src, dst string)
		expect      func(t *testing.T, src, dst string, err error)
	}{
		{
			name:        "copy the bootstrap across file systems",
			crossDevice: true,
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, err := os.ReadFile(dst)
				assert.NoError(err)
				assert.Equal(bootstrapFile, string(data))
				srcInfo, _ := os.Stat(src)
				dstInfo, _ := os.Stat(dst)
				assert.False(os.SameFile(srcInfo, dstInfo))
			},
		},
		{
			name:    "refuse a bootstrap linked to a host file",
			symlink: true,
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.NoFileExists(dst)
			},
		},
		{
			name: "link the bootstrap",
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				srcInfo, _ := os.Stat(src)
				dstInfo, _ := os.Stat(dst)
				assert.True(os.SameFile(srcInfo, dstInfo))
			},
		},
		{
			name:    "replace a stale bootstrap",
			existed: true,
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, _ := os.ReadFile(dst)
				assert.Equal(bootstrapFile, string(data))
			},
		},
		{
			name: "stale bootstrap that cannot be removed",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(dst, "child"), 0o755))
			},
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "remove "+dst)
				assert.DirExists(dst)
			},
		},
		{
			name: "image dir that links to itself",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.RemoveAll(filepath.Dir(src)))
				assert.NoError(t, os.Symlink("image", filepath.Dir(src)))
			},
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "resolve image dir")
				assert.NoFileExists(dst)
			},
		},
		{
			name: "layer without a bootstrap",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.Remove(src))
			},
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, os.ErrNotExist)
				assert.NoFileExists(dst)
			},
		},
		{
			name: "target dir that does not exist",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.Remove(filepath.Dir(dst)))
			},
			expect: func(t *testing.T, src, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "link "+src+" to "+dst)
				assert.NoFileExists(dst)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsDir := t.TempDir()
			assert.NoError(t, os.CopyFS(fsDir, mockLayerFS))
			if tc.symlink {
				src := filepath.Join(fsDir, "image", bootstrapFile)
				assert.NoError(t, os.Remove(src))
				assert.NoError(t, os.Symlink("/etc/hostname", src))
			}

			dst := filepath.Join(t.TempDir(), bootstrapFile)
			if tc.crossDevice {
				shm, err := os.MkdirTemp("/dev/shm", "nydus-test-") //nolint:usetesting // another file system than t.TempDir
				if err != nil {
					t.Skipf("create a dir on /dev/shm: %v", err)
				}
				t.Cleanup(func() { os.RemoveAll(shm) })

				var a, b unix.Stat_t
				if unix.Stat(fsDir, &a) != nil || unix.Stat(shm, &b) != nil || a.Dev == b.Dev {
					t.Skip("/dev/shm is on the same file system")
				}

				dst = filepath.Join(shm, bootstrapFile)
			}

			if tc.existed {
				assert.NoError(t, os.WriteFile(dst, []byte("stale"), 0o644))
			}

			src := filepath.Join(fsDir, "image", bootstrapFile)
			if tc.prepare != nil {
				tc.prepare(t, src, dst)
			}

			layer, err := NewBootstrapLayer(fsDir)
			if err == nil {
				err = layer.linkBootstrapTo(dst)
			}
			tc.expect(t, src, dst, err)
		})
	}
}

func TestBootstrapLayer_prepareBlobMetas(t *testing.T) {
	tests := []struct {
		name   string
		cached map[string]string
		expect func(t *testing.T, cacheDir string, err error)
	}{
		{
			name: "link blob meta and touch gc lock",
			expect: func(t *testing.T, cacheDir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, _ := os.ReadFile(filepath.Join(cacheDir, mockBlobID+config.CacheBlobMetaSuffix))
				assert.Equal("meta", string(data))

				info, statErr := os.Stat(filepath.Join(cacheDir, mockBlobID+config.CacheGCLockSuffix))
				if assert.NoError(statErr) {
					assert.WithinDuration(time.Now(), info.ModTime(), time.Minute)
				}
			},
		},
		{
			name:   "keep a cached meta and refresh gc lock mtime",
			cached: map[string]string{mockBlobID + config.CacheBlobMetaSuffix: "cached", mockBlobID + config.CacheGCLockSuffix: ""},
			expect: func(t *testing.T, cacheDir string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, _ := os.ReadFile(filepath.Join(cacheDir, mockBlobID+config.CacheBlobMetaSuffix))
				assert.Equal("cached", string(data))

				info, statErr := os.Stat(filepath.Join(cacheDir, mockBlobID+config.CacheGCLockSuffix))
				if assert.NoError(statErr) {
					assert.WithinDuration(time.Now(), info.ModTime(), time.Minute)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsDir, cacheDir := t.TempDir(), t.TempDir()
			assert.NoError(t, os.CopyFS(fsDir, fstest.MapFS{
				"image/" + bootstrapFile:                           {Data: []byte(bootstrapFile), Mode: 0o644},
				"image/" + mockBlobID + config.CacheBlobMetaSuffix: {Data: []byte("meta"), Mode: 0o644},
			}))
			for name, content := range tc.cached {
				path := filepath.Join(cacheDir, name)
				assert.NoError(t, os.WriteFile(path, []byte(content), 0o644))
				assert.NoError(t, os.Chtimes(path, time.Unix(0, 0), time.Unix(0, 0)))
			}

			layer, err := NewBootstrapLayer(fsDir)
			assert.NoError(t, err)
			tc.expect(t, cacheDir, layer.prepareBlobMetas(cacheDir))
		})
	}
}

func TestBootstrapLayer_copyFile(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(t *testing.T, src, dst string)
		expect  func(t *testing.T, dst string, err error)
	}{
		{
			name: "copy through a temporary file",
			expect: func(t *testing.T, dst string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, err := os.ReadFile(dst)
				assert.NoError(err)
				assert.Equal(bootstrapFile, string(data))
				info, err := os.Stat(dst)
				assert.NoError(err)
				assert.Equal(os.FileMode(0o644), info.Mode())
				entries, err := os.ReadDir(filepath.Dir(dst))
				assert.NoError(err)
				assert.Len(entries, 1)
			},
		},
		{
			name: "source that does not exist",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.Remove(src))
			},
			expect: func(t *testing.T, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "open ")
				assert.ErrorIs(err, os.ErrNotExist)
				assert.NoFileExists(dst)
			},
		},
		{
			name: "target dir that does not exist",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.Remove(filepath.Dir(dst)))
			},
			expect: func(t *testing.T, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "create temporary file for "+dst)
			},
		},
		{
			name: "source that cannot be read leaves no temporary file",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.Remove(src))
				assert.NoError(t, os.Mkdir(src, 0o755))
			},
			expect: func(t *testing.T, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "copy ")
				entries, err := os.ReadDir(filepath.Dir(dst))
				assert.NoError(err)
				assert.Empty(entries)
			},
		},
		{
			name: "target that cannot be replaced leaves no temporary file",
			prepare: func(t *testing.T, src, dst string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(dst, "child"), 0o755))
			},
			expect: func(t *testing.T, dst string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "rename ")
				entries, err := os.ReadDir(filepath.Dir(dst))
				assert.NoError(err)
				assert.Len(entries, 1)
				assert.DirExists(dst)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsDir := t.TempDir()
			assert.NoError(t, os.CopyFS(fsDir, mockLayerFS))
			layer, err := NewBootstrapLayer(fsDir)
			assert.NoError(t, err)
			src, dst := filepath.Join(fsDir, "image", bootstrapFile), filepath.Join(t.TempDir(), bootstrapFile)
			if tc.prepare != nil {
				tc.prepare(t, src, dst)
			}

			tc.expect(t, dst, layer.copyFile(src, dst))
		})
	}
}
