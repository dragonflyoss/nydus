/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package atomicfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCopy(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, dst string)
		expect func(t *testing.T, dst, tmp string, err error)
	}{
		{
			name:  "copy to a new file",
			setup: func(t *testing.T, dst string) {},
			expect: func(t *testing.T, dst, tmp string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, err := os.ReadFile(dst)
				assert.NoError(err)
				assert.Equal("foo", string(data))
				info, err := os.Stat(dst)
				assert.NoError(err)
				assert.Equal(os.FileMode(0o755), info.Mode().Perm())
				assert.NoFileExists(tmp)
			},
		},
		{
			name: "replace an existing file",
			setup: func(t *testing.T, dst string) {
				assert.NoError(t, os.WriteFile(dst, []byte("a longer old content"), 0o600))
			},
			expect: func(t *testing.T, dst, tmp string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				data, err := os.ReadFile(dst)
				assert.NoError(err)
				assert.Equal("foo", string(data))
			},
		},
		{
			name: "remove the temporary file when rename fails",
			setup: func(t *testing.T, dst string) {
				assert.NoError(t, os.MkdirAll(filepath.Join(dst, "busy"), 0o755))
			},
			expect: func(t *testing.T, dst, tmp string, err error) {
				assert := assert.New(t)
				assert.ErrorContains(err, "rename "+tmp+" to "+dst)
				assert.NoFileExists(tmp)
				assert.DirExists(filepath.Join(dst, "busy"))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dst := filepath.Join(t.TempDir(), "file")
			tc.setup(t, dst)
			tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
			assert.NoError(t, err)

			tc.expect(t, dst, tmp.Name(), Copy(dst, strings.NewReader("foo"), tmp, 0o755))
		})
	}
}
