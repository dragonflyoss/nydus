/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package pipeline

import "github.com/pkg/errors"

// PackInput describes the mutually exclusive input modes accepted by
// nydusify pack: a deferred staging layout (--staging-dir) or an existing
// bootstrap with any referenced local or parent blobs (--bootstrap).
type PackInput struct {
	// StagingDir is a deferred staging directory containing staging.boot,
	// staging.data, and staging.meta.json.
	StagingDir string

	// CacheDir is the shared decoded blob cache directory used during staging
	// compaction.
	CacheDir string

	// BootstrapPath is an existing image.boot path to package.
	BootstrapPath string

	// BlobPaths are explicit local full blob file paths referenced by BootstrapPath.
	BlobPaths []string

	// BlobDir is a directory of digest-named full blobs referenced by BootstrapPath.
	BlobDir string

	// ParentImages are existing registry nydus images whose blobs are reused.
	ParentImages []string
}

// ValidatePackInputs validates the input flags for nydusify pack.
func ValidatePackInputs(input PackInput) error {
	if input.CacheDir != "" && input.StagingDir == "" {
		return errors.New("--cache-dir requires --staging-dir")
	}
	if len(input.ParentImages) > 1 {
		return errors.New("only one --parent-image is supported")
	}
	if input.StagingDir != "" {
		if input.BootstrapPath != "" || len(input.BlobPaths) > 0 || input.BlobDir != "" {
			return errors.New("--staging-dir cannot be combined with --bootstrap/--blob/--blob-dir")
		}
		return nil
	}
	if input.BootstrapPath == "" {
		if len(input.BlobPaths) > 0 || input.BlobDir != "" || len(input.ParentImages) > 0 {
			return errors.New("--bootstrap is required when using --blob, --blob-dir, or --parent-image")
		}
		return errors.New("one of --staging-dir or --bootstrap is required")
	}

	return nil
}
