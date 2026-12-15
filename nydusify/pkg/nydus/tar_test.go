/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package nydus

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

var (
	errMockWrite = errors.New("mock write failed")

	mockBlobMetas = []BlobMetaFile{{Name: "blob.blob.meta", Data: []byte("m")}}
)

type mockWriter struct {
	remaining int
}

func (w *mockWriter) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		return 0, errMockWrite
	}

	w.remaining -= len(p)
	return len(p), nil
}

type mockReader struct {
	largest int
}

func (r *mockReader) Read(p []byte) (int, error) {
	r.largest = max(r.largest, len(p))
	clear(p)

	return len(p), nil
}

func TestWriteBootstrapTarFromReader(t *testing.T) {
	tests := []struct {
		name   string
		expect func(t *testing.T)
	}{
		{
			name: "fail to write bootstrap dir header",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "bootstrap dir header")
			},
		},
		{
			name: "fail to write bootstrap file header",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{remaining: 512}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "bootstrap file header")
			},
		},
		{
			name: "fail to write blob meta header",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{remaining: 1024}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "blob meta header")
			},
		},
		{
			name: "fail to write blob meta",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{remaining: 1536}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "write blob meta")
			},
		},
		{
			name: "fail to write appended file header",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{remaining: 2048}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "appended file header")
			},
		},
		{
			name: "fail to write appended file",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				err := WriteBootstrapTarFromReader(tar.NewWriter(&mockWriter{remaining: 2560}), strings.NewReader(""), 0, mockBlobMetas, mockAppendFiles)
				assert.ErrorIs(err, errMockWrite)
				assert.ErrorContains(err, "write appended file")
			},
		},
		{
			name: "reject negative bootstrap size",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				assert.ErrorContains(WriteBootstrapTarFromReader(tar.NewWriter(io.Discard), strings.NewReader(""), -1, nil, nil), "bootstrap file header")
			},
		},
		{
			name: "stream bootstrap in bounded reads",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				bootstrap := &mockReader{}
				assert.NoError(WriteBootstrapTarFromReader(tw, bootstrap, 2<<20, nil, nil))
				assert.NoError(tw.Close())
				assert.LessOrEqual(bootstrap.largest, 32*1024)

				files := mockUntar(t, archive.Bytes())
				assert.Len(files, 1)
				assert.Len(files[BootstrapFileNameInLayer], 2<<20)
			},
		},
		{
			name: "reject short bootstrap",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				assert.Error(WriteBootstrapTarFromReader(tar.NewWriter(io.Discard), strings.NewReader("short"), 100, nil, nil))
			},
		},
		{
			name: "deduplicate identical blob meta entries",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				dupMetas := []BlobMetaFile{
					{Name: "a.blob.meta", Data: []byte("meta-a")},
					{Name: "b.blob.meta", Data: []byte("meta-b")},
					{Name: "a.blob.meta", Data: []byte("meta-a")},
				}
				assert.NoError(WriteBootstrapTarFromReader(tw, strings.NewReader("boot"), 4, dupMetas, nil))
				assert.NoError(tw.Close())

				files := mockUntar(t, archive.Bytes())
				assert.Equal(map[string][]byte{
					BootstrapFileNameInLayer:            []byte("boot"),
					BlobMetaDirInLayer + "/a.blob.meta": []byte("meta-a"),
					BlobMetaDirInLayer + "/b.blob.meta": []byte("meta-b"),
				}, files)
			},
		},
		{
			name: "reject conflicting duplicate blob meta entries",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				dupMetas := []BlobMetaFile{
					{Name: "a.blob.meta", Data: []byte("meta-a")},
					{Name: "a.blob.meta", Data: []byte("different")},
				}
				assert.ErrorContains(WriteBootstrapTarFromReader(tw, strings.NewReader("boot"), 4, dupMetas, nil), `conflicting blob meta "a.blob.meta"`)
				assert.Empty(archive.Bytes(), "validation must fail before writing tar headers")
			},
		},
		{
			name: "reject append file colliding with image.boot",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				err := WriteBootstrapTar(tw, []byte("real-boot"), mockBlobMetas, []AppendFile{
					{Name: "image.boot", Data: []byte("shadow-boot")},
				})
				assert.ErrorContains(err, "duplicate bootstrap tar entry image/image.boot")
				assert.Empty(archive.Bytes(), "validation must fail before writing tar headers")
			},
		},
		{
			name: "reject append file colliding with blob meta sidecar",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				err := WriteBootstrapTar(tw, []byte("boot"), mockBlobMetas, []AppendFile{
					{Name: "blob.blob.meta", Data: []byte("collide")},
				})
				assert.ErrorContains(err, "duplicate bootstrap tar entry image/blob.blob.meta")
				assert.Empty(archive.Bytes())
			},
		},
		{
			name: "reject duplicate append file names",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				err := WriteBootstrapTar(tw, []byte("boot"), nil, []AppendFile{
					{Name: "extra.json", Data: []byte("1")},
					{Name: "extra.json", Data: []byte("2")},
				})
				assert.ErrorContains(err, "duplicate bootstrap tar entry image/extra.json")
				assert.Empty(archive.Bytes())
			},
		},
		{
			name: "reject blob meta colliding with image.boot",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				err := WriteBootstrapTar(tw, []byte("boot"), []BlobMetaFile{
					{Name: "image.boot", Data: []byte("meta")},
				}, nil)
				assert.ErrorContains(err, "duplicate bootstrap tar entry image/image.boot")
				assert.Empty(archive.Bytes())
			},
		},
		{
			name: "reject invalid bootstrap tar entry names",
			expect: func(t *testing.T) {
				assert := assert.New(t)
				for _, bad := range []string{"", ".", "..", "sub/file", "../escape"} {
					var archive bytes.Buffer
					err := WriteBootstrapTar(tar.NewWriter(&archive), []byte("boot"), nil, []AppendFile{{Name: bad, Data: []byte("x")}})
					assert.ErrorContains(err, "invalid bootstrap tar entry name", "name=%q", bad)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.expect(t)
		})
	}
}
