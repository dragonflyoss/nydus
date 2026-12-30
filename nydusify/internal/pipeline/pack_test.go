/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"

	"github.com/dragonflyoss/nydus/nydusify/pkg/nydus"
)

func TestStagingBuilderHelper(t *testing.T) {
	if os.Getenv("NYDUS_STAGING_TEST_HELPER") != "1" {
		return
	}
	args := os.Args
	for len(args) > 0 && args[0] != "--" {
		args = args[1:]
	}
	args = args[1:]
	if len(args) < 5 || args[0] != "pack" || args[1] != "--staging-dir" || args[3] != "--log-level" {
		os.Exit(20)
	}

	dir := args[2]
	mode := os.Getenv("NYDUS_STAGING_TEST_MODE")
	if mode == "reader-config" {
		wantArgs := []string{
			"pack",
			"--staging-dir", dir,
			"--log-level", "debug",
			"--prune-blobs",
			"--compact-max-blobs", "2",
			"--config", filepath.Join(dir, "reader config.json"),
		}
		if !slices.Equal(args, wantArgs) || os.Getenv("NYDUS_PACK_COMPRESSOR") != "" {
			os.Exit(21)
		}
	}
	if mode == "sleep" {
		time.Sleep(time.Minute)
		os.Exit(22)
	}
	if mode != "parent" {
		if _, err := fmt.Fprint(os.Stdout, "compressed"); err != nil {
			os.Exit(23)
		}
		if mode == "wait-after-output" {
			time.Sleep(time.Minute)
			os.Exit(22)
		}
		if mode == "fail" {
			fmt.Fprint(os.Stderr, strings.Repeat("failure", 20000))
			os.Exit(7)
		}
		id := digest.FromString("compressed").Encoded()
		if mode == "mismatch" {
			id = digest.FromString("other").Encoded()
		}
		sourcePath := filepath.Join(dir, nydus.StagingDataFile)
		dataPath := filepath.Join(dir, id+".blob.data")
		if os.Link(sourcePath, dataPath) != nil && mode != "retry" {
			_ = os.Remove(dataPath)
			if os.Link(sourcePath, dataPath) != nil {
				os.Exit(24)
			}
		}
		for _, suffix := range []string{".blob.meta", ".group.map"} {
			if os.WriteFile(filepath.Join(dir, id+suffix), []byte("sidecar"), 0o600) != nil {
				os.Exit(25)
			}
		}
		if mode == "missing-sidecar" {
			_ = os.Remove(filepath.Join(dir, id+".group.map"))
		}
	}
	if mode == "missing-bootstrap" {
		os.Exit(0)
	}
	if os.WriteFile(filepath.Join(dir, nydus.ImageBootstrapFile), []byte("bootstrap"), 0o600) != nil {
		os.Exit(27)
	}
	os.Exit(0)
}

func mockStagingBuilder(t *testing.T, dir string) string {
	t.Helper()
	t.Setenv("NYDUS_STAGING_TEST_HELPER", "1")
	path := filepath.Join(dir, "builder")
	script := "#!/bin/sh\nexec '" + strings.ReplaceAll(os.Args[0], "'", "'\\''") + "' -test.run=TestStagingBuilderHelper -- \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

type mockStagingUpload struct {
	data      bytes.Buffer
	ctx       context.Context
	block     bool
	finished  bool
	aborted   bool
	finishErr error
}

func (u *mockStagingUpload) Write(p []byte) (int, error) {
	if u.block {
		<-u.ctx.Done()
		return 0, u.ctx.Err()
	}
	return u.data.Write(p)
}

func (u *mockStagingUpload) Finish() (ocispec.Descriptor, error) {
	if u.finishErr != nil {
		return ocispec.Descriptor{}, u.finishErr
	}
	u.finished = true
	return ocispec.Descriptor{
		Digest:    digest.FromBytes(u.data.Bytes()),
		Size:      int64(u.data.Len()),
		MediaType: nydus.MediaTypeNydusBlob,
		Annotations: map[string]string{
			"org.example.stream": "preserved",
		},
	}, nil
}

func (u *mockStagingUpload) Abort() {
	if !u.finished {
		u.aborted = true
	}
}

func TestPackStaging(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		wantBlobs int
		wantErr   bool
	}{
		{name: "pack and stream blob", mode: "success", wantBlobs: 1},
		{name: "metadata-only parent layout skips upload", mode: "parent", wantBlobs: 0},
		{name: "forward prune compact config and log level", mode: "reader-config", wantBlobs: 1},
		{name: "reject mismatched sidecar digest", mode: "mismatch", wantErr: true},
		{name: "reap failing builder while upload blocks", mode: "fail", wantErr: true},
		{name: "cancel stalled builder on timeout", mode: "sleep", wantErr: true},
		{name: "reject missing sidecar", mode: "missing-sidecar", wantErr: true},
		{name: "reject missing bootstrap", mode: "missing-bootstrap", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			dir := t.TempDir()
			t.Setenv("NYDUS_STAGING_TEST_MODE", tc.mode)

			original := bytes.Repeat([]byte{42}, 4096)
			dataPath := filepath.Join(dir, nydus.StagingDataFile)
			assert.NoError(os.WriteFile(dataPath, original, 0o600))
			before, err := os.Stat(dataPath)
			assert.NoError(err)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if tc.mode == "sleep" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
			}

			upload := &mockStagingUpload{block: tc.mode == "fail"}
			options := nydus.StagingPackOption{
				BuilderPath: mockStagingBuilder(t, dir),
				StagingDir:  dir,
			}
			if tc.mode == "reader-config" {
				t.Setenv("NYDUS_PACK_COMPRESSOR", "lz4")
				options.PruneBlobs = true
				options.CompactMaxBlobs = 2
				options.ConfigPath = filepath.Join(dir, "reader config.json")
				options.LogLevel = "debug"
			}

			boot, blobs, err := packStaging(ctx, options, func(ctx context.Context) (stagingUpload, error) {
				assert.NotEqual("parent", tc.mode)
				upload.ctx = ctx
				return upload, nil
			})

			if tc.wantErr {
				assert.Error(err)
				if tc.mode == "fail" {
					assert.LessOrEqual(len(err.Error()), 9000)
				}
			} else {
				assert.NoError(err)
				assert.Equal(filepath.Join(dir, nydus.ImageBootstrapFile), boot)
				assert.Len(blobs, tc.wantBlobs)
				if tc.wantBlobs > 0 {
					assert.True(upload.finished)
					assert.Equal(nydus.MediaTypeNydusBlob, blobs[0].Descriptor.MediaType)
					assert.Equal("preserved", blobs[0].Descriptor.Annotations["org.example.stream"])
				}

				marker := filepath.Join(dir, nydus.ImageManifestFile)
				_, statErr := os.Lstat(marker)
				assert.True(os.IsNotExist(statErr))

				assert.NoError(os.WriteFile(marker, []byte("{}"), 0o600))
				_, _, err = packStaging(ctx, options, func(context.Context) (stagingUpload, error) {
					t.Error("published staging layout started upload")
					return nil, nil
				})
				assert.Error(err)
			}

			after, err := os.Stat(dataPath)
			assert.NoError(err)
			assert.True(os.SameFile(before, after))
			actual, err := os.ReadFile(dataPath)
			assert.NoError(err)
			assert.Equal(original, actual)
		})
	}
}

func TestPackStaging_PreservesUploadOpenError(t *testing.T) {
	assert := assert.New(t)
	dir := t.TempDir()
	t.Setenv("NYDUS_STAGING_TEST_MODE", "wait-after-output")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	openErr := errors.New("registry refused to open the upload")
	options := nydus.StagingPackOption{
		BuilderPath: mockStagingBuilder(t, dir),
		StagingDir:  dir,
	}
	_, _, err := packStaging(ctx, options, func(context.Context) (stagingUpload, error) {
		return nil, openErr
	})
	assert.ErrorIs(err, openErr)
	_, statErr := os.Lstat(filepath.Join(dir, nydus.ImageManifestFile))
	assert.True(os.IsNotExist(statErr))
}

func TestPackStaging_RetriesWithoutPublicationMarker(t *testing.T) {
	tests := []struct {
		name             string
		mode             string
		finishErr        error
		wantFirstSuccess bool
	}{
		{name: "retry after finish failure", mode: "success", finishErr: errors.New("injected Finish failure")},
		{name: "retry after digest mismatch", mode: "mismatch"},
		{name: "retry after unpublished pack", mode: "success", wantFirstSuccess: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert := assert.New(t)
			dir := t.TempDir()
			t.Setenv("NYDUS_STAGING_TEST_MODE", tc.mode)
			assert.NoError(os.WriteFile(filepath.Join(dir, nydus.StagingDataFile), []byte("payload"), 0o600))

			builder := mockStagingBuilder(t, dir)
			first := &mockStagingUpload{finishErr: tc.finishErr}
			_, _, err := packStaging(
				context.Background(),
				nydus.StagingPackOption{BuilderPath: builder, StagingDir: dir},
				func(context.Context) (stagingUpload, error) { return first, nil },
			)
			assert.Equal(tc.wantFirstSuccess, err == nil)

			t.Setenv("NYDUS_STAGING_TEST_MODE", "success")
			retry := &mockStagingUpload{}
			_, blobs, err := packStaging(
				context.Background(),
				nydus.StagingPackOption{BuilderPath: builder, StagingDir: dir},
				func(context.Context) (stagingUpload, error) { return retry, nil },
			)
			assert.NoError(err)
			assert.True(retry.finished)
			assert.Len(blobs, 1)
		})
	}
}
