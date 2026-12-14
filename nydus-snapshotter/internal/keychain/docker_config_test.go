/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAuthConfig_decode(t *testing.T) {
	tests := []struct {
		name   string
		auth   string
		expect func(t *testing.T, username, password string, err error)
	}{
		{
			name: "padded auth with whitespace",
			auth: "  " + base64.StdEncoding.EncodeToString([]byte("user:pa:ss1")) + "\n",
			expect: func(t *testing.T, username, password string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("user", username)
				assert.Equal("pa:ss1", password)
			},
		},
		{
			name: "unpadded auth with whitespace",
			auth: " " + base64.RawStdEncoding.EncodeToString([]byte("user:pass1")) + " ",
			expect: func(t *testing.T, username, password string, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal("user", username)
				assert.Equal("pass1", password)
			},
		},
		{
			name: "invalid base64",
			auth: "!!!",
			expect: func(t *testing.T, username, password string, err error) {
				assert := assert.New(t)
				assert.Error(err)
				assert.Empty(username)
				assert.Empty(password)
			},
		},
		{
			name: "missing colon",
			auth: base64.StdEncoding.EncodeToString([]byte("user")),
			expect: func(t *testing.T, username, password string, err error) {
				assert := assert.New(t)
				assert.EqualError(err, "auth is not in username:password format")
				assert.Empty(username)
				assert.Empty(password)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := &authConfig{Auth: tc.auth}
			username, password, err := a.decode()
			tc.expect(t, username, password, err)
		})
	}
}
