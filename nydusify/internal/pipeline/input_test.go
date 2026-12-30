/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package pipeline

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestValidatePackInputs(t *testing.T) {
	tests := []struct {
		name   string
		input  PackInput
		expect func(t *testing.T, err error)
	}{
		{
			name:  "artifact with local blob",
			input: PackInput{BootstrapPath: "/tmp/image.boot", BlobPaths: []string{"/tmp/blob"}},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name:  "artifact with parent image only",
			input: PackInput{BootstrapPath: "/tmp/image.boot", ParentImages: []string{"localhost:5000/repo/image:parent"}},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name:  "staging dir mode",
			input: PackInput{StagingDir: "/tmp/staging"},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name:  "staging dir with cache dir and parent image",
			input: PackInput{StagingDir: "/tmp/staging", CacheDir: "/tmp/cache", ParentImages: []string{"localhost:5000/repo/image:parent"}},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name:  "reject cache dir without staging dir",
			input: PackInput{BootstrapPath: "/tmp/image.boot", CacheDir: "/tmp/cache"},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--cache-dir requires --staging-dir")
			},
		},
		{
			name:  "reject staging dir combined with bootstrap",
			input: PackInput{StagingDir: "/tmp/staging", BootstrapPath: "/tmp/image.boot"},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--staging-dir cannot be combined with --bootstrap/--blob/--blob-dir")
			},
		},
		{
			name:  "reject staging dir combined with blob",
			input: PackInput{StagingDir: "/tmp/staging", BlobPaths: []string{"/tmp/blob"}},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--staging-dir cannot be combined with --bootstrap/--blob/--blob-dir")
			},
		},
		{
			name:  "reject staging dir combined with blob dir",
			input: PackInput{StagingDir: "/tmp/staging", BlobDir: "/tmp/blobs"},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--staging-dir cannot be combined with --bootstrap/--blob/--blob-dir")
			},
		},
		{
			name: "reject missing inputs",
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "one of --staging-dir or --bootstrap is required")
			},
		},
		{
			name:  "reject blob without bootstrap",
			input: PackInput{BlobPaths: []string{"/tmp/blob"}},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--bootstrap is required when using --blob, --blob-dir, or --parent-image")
			},
		},
		{
			name:  "reject blob dir without bootstrap",
			input: PackInput{BlobDir: "/tmp/blobs"},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "--bootstrap is required when using --blob, --blob-dir, or --parent-image")
			},
		},
		{
			name:  "defer payload validation of bootstrap only artifact",
			input: PackInput{BootstrapPath: "/tmp/image.boot"},
			expect: func(t *testing.T, err error) {
				assert.NoError(t, err)
			},
		},
		{
			name: "reject multiple parent images with bootstrap",
			input: PackInput{
				BootstrapPath: "/tmp/image.boot",
				ParentImages: []string{
					"localhost:5000/repo/image:parent-a",
					"localhost:5000/repo/image:parent-b",
				},
			},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "only one --parent-image is supported")
			},
		},
		{
			name: "reject multiple parent images with staging dir",
			input: PackInput{
				StagingDir: "/tmp/staging",
				ParentImages: []string{
					"localhost:5000/repo/image:parent-a",
					"localhost:5000/repo/image:parent-b",
				},
			},
			expect: func(t *testing.T, err error) {
				assert.EqualError(t, err, "only one --parent-image is supported")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t, ValidatePackInputs(tc.input))
		})
	}
}
