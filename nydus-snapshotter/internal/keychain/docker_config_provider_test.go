/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

var (
	mockDockerConfig = `{"auths":{"https://index.docker.io/v1/":{"auth":"dXNlcjpwYXNz"}}}`

	mockDockerHubTarget registryKey = "docker.io/library/ubuntu"
)

func TestNewDockerConfigProvider(t *testing.T) {
	tests := []struct {
		name   string
		path   string
		expect func(t *testing.T, d *dockerConfigProvider)
	}{
		{
			name: "kubelet search paths",
			expect: func(t *testing.T, d *dockerConfigProvider) {
				assert := assert.New(t)
				assert.Equal([]string{"/var/lib/kubelet/config.json", "/root/.docker/config.json", "/.docker/config.json"}, d.paths)
			},
		},
		{
			name: "configured path",
			path: "/etc/nydus-snapshotter/config.json",
			expect: func(t *testing.T, d *dockerConfigProvider) {
				assert := assert.New(t)
				assert.Equal([]string{"/etc/nydus-snapshotter/config.json"}, d.paths)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, newDockerConfigProvider(tc.path))
		})
	}
}

func TestDockerConfigProvider_lookup(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		expect func(t *testing.T, d *dockerConfigProvider, dir string)
	}{
		{
			name:  "read auths",
			files: map[string]string{"second.json": mockDockerConfig},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				assert.Equal(mockBasic, creds[0].basic())
				assert.Equal(filepath.Join(dir, "second.json"), creds[0].source)
			},
		},
		{
			name: "first file found wins",
			files: map[string]string{
				"first.json":  `{"auths":{"docker.io":{"username":"first","password":"pass"}}}`,
				"second.json": mockDockerConfig,
			},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				assert.Equal("first", creds[0].Username)
			},
		},
		{
			name:  "no file",
			files: map[string]string{},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Empty(creds)
			},
		},
		{
			name:  "malformed file",
			files: map[string]string{"first.json": `{"auths":`},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.Error(err)
				assert.Empty(creds)
			},
		},
		{
			name: "malformed first file returns error",
			files: map[string]string{
				"first.json":  `{"auths":`,
				"second.json": mockDockerConfig,
			},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.ErrorContains(err, "parse docker config")
				assert.Empty(creds)
			},
		},
		{
			name:  "credential helpers only",
			files: map[string]string{"first.json": `{"credsStore":"desktop","credHelpers":{"gcr.io":"gcloud"}}`},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Empty(creds)
			},
		},
		{
			name: "keep the credentials read last while the file does not parse",
			files: map[string]string{
				"first.json":  mockDockerConfig,
				"second.json": `{"auths":{"registry.example.com":{"username":"user","password":"pass"}}}`,
			},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				assert.NoError(os.WriteFile(filepath.Join(dir, "first.json"), []byte(`{"auths":`), 0o600))
				creds, err = d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				creds, err = d.lookup(t.Context(), "registry.example.com/app")
				assert.NoError(err)
				assert.Empty(creds)
				assert.NoError(os.WriteFile(filepath.Join(dir, "first.json"), []byte(`{"auths":{}}`), 0o600))
				creds, err = d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Empty(creds)
			},
		},
		{
			name:  "read again after a change",
			files: map[string]string{"first.json": mockDockerConfig},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				assert.NoError(os.WriteFile(filepath.Join(dir, "first.json"), []byte(`{"auths":{"registry.example.com":{"username":"user","password":"pass"}}}`), 0o600))
				creds, err = d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Empty(creds)
				creds, err = d.lookup(t.Context(), "registry.example.com/app")
				assert.NoError(err)
				assert.Len(creds, 1)
			},
		},
		{
			name:  "config is a directory",
			files: map[string]string{"second.json": mockDockerConfig},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				assert.NoError(os.Mkdir(filepath.Join(dir, "first.json"), 0o700))
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.ErrorContains(err, "is a directory")
				assert.Empty(creds)
			},
		},
		{
			name:  "clear cached config after file removal",
			files: map[string]string{"first.json": mockDockerConfig},
			expect: func(t *testing.T, d *dockerConfigProvider, dir string) {
				assert := assert.New(t)
				creds, err := d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Len(creds, 1)
				assert.NotNil(d.last.Load())
				assert.NoError(os.Remove(filepath.Join(dir, "first.json")))
				creds, err = d.lookup(t.Context(), mockDockerHubTarget)
				assert.NoError(err)
				assert.Empty(creds)
				assert.Nil(d.last.Load())
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tc.files {
				assert.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
			}

			d := &dockerConfigProvider{paths: []string{filepath.Join(dir, "first.json"), filepath.Join(dir, "second.json")}}
			tc.expect(t, d, dir)
		})
	}
}

func TestDockerConfigProvider_load(t *testing.T) {
	tests := []struct {
		name   string
		files  map[string]string
		expect func(t *testing.T, k *keyring, err error)
	}{
		{
			name:  "no file returns not exist",
			files: map[string]string{},
			expect: func(t *testing.T, k *keyring, err error) {
				assert := assert.New(t)
				assert.Nil(k)
				assert.ErrorIs(err, os.ErrNotExist)
			},
		},
		{
			name:  "malformed file returns parse error",
			files: map[string]string{"first.json": `{"auths":`},
			expect: func(t *testing.T, k *keyring, err error) {
				assert := assert.New(t)
				assert.Nil(k)
				assert.ErrorContains(err, "parse docker config")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range tc.files {
				assert.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
			}

			d := &dockerConfigProvider{paths: []string{filepath.Join(dir, "first.json"), filepath.Join(dir, "second.json")}}
			k, err := d.load(t.Context())
			tc.expect(t, k, err)
		})
	}
}
