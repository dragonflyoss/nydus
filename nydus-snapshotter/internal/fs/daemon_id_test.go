/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"strings"
	"testing"

	"github.com/containerd/errdefs"
	"github.com/stretchr/testify/assert"
)

func TestDaemonIDFromName(t *testing.T) {
	tests := []struct {
		name    string
		process string
		expect  func(t *testing.T, id daemonID, ok bool)
	}{
		{
			name:    "daemon name",
			process: mockName,
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.True(ok)
				assert.Equal(mockChainID, id.ChainID())
				assert.Equal(mockName, id.Name())
				assert.Equal(mockPreheatName, id.PreheatName())
				assert.Equal("abababababab", id.Short())
				parsed, err := daemonIDFromChainID(mockChainID)
				assert.NoError(err)
				assert.Equal(id, parsed)
			},
		},
		{
			name:    "other name",
			process: "nydusd-abc",
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
		{
			name:    "preheat name",
			process: mockPreheatName,
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
		{
			name:    "name without the daemon prefix",
			process: "containerd",
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
		{
			name:    "name with unexpected suffix",
			process: mockName + ".service",
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := daemonIDFromName(tc.process)
			tc.expect(t, id, ok)
		})
	}
}

func TestDaemonIDFromPreheatName(t *testing.T) {
	tests := []struct {
		name    string
		process string
		expect  func(t *testing.T, id daemonID, ok bool)
	}{
		{
			name:    "preheat name",
			process: mockPreheatName,
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.True(ok)
				assert.Equal(mockChainID, id.ChainID())
				assert.Equal(mockPreheatName, id.PreheatName())
			},
		},
		{
			name:    "other name",
			process: "nydusd-preheat-abc",
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
		{
			name:    "daemon name",
			process: mockName,
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
		{
			name:    "name with unexpected suffix",
			process: mockPreheatName + ".service",
			expect: func(t *testing.T, id daemonID, ok bool) {
				assert := assert.New(t)
				assert.False(ok)
				assert.Empty(id)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := daemonIDFromPreheatName(tc.process)
			tc.expect(t, id, ok)
		})
	}
}

func TestDaemonIDFromChainID(t *testing.T) {
	tests := []struct {
		name    string
		chainID string
		expect  func(t *testing.T, id daemonID, err error)
	}{
		{
			name:    "sha256 chain id",
			chainID: mockChainID,
			expect: func(t *testing.T, id daemonID, err error) {
				assert := assert.New(t)
				assert.NoError(err)
				assert.Equal(mockChainID, id.ChainID())
			},
		},
		{
			name:    "chain id of another algorithm",
			chainID: "sha512:" + strings.Repeat("ab", 64),
			expect: func(t *testing.T, id daemonID, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.Empty(id)
			},
		},
		{
			name:    "no digest",
			chainID: "../../etc",
			expect: func(t *testing.T, id daemonID, err error) {
				assert := assert.New(t)
				assert.ErrorIs(err, errdefs.ErrInvalidArgument)
				assert.Empty(id)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			id, err := daemonIDFromChainID(tc.chainID)
			tc.expect(t, id, err)
		})
	}
}
