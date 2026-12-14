/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package fs

import (
	"fmt"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
)

const (
	// daemonNamePrefix prefixes every managed daemon process and cgroup.
	daemonNamePrefix = "nydusd-"

	// preheatNamePrefix prefixes every managed preheat process and cgroup.
	preheatNamePrefix = daemonNamePrefix + "preheat-"

	// shortIDLength is the length of the daemon ID prefix shown in mount
	// sources.
	shortIDLength = 12
)

// daemonID identifies the daemon of an image: the hex digest of its bootstrap
// layer's chain ID, which names its processes, cgroups and directories.
type daemonID string

// daemonIDFromChainID returns the daemon ID of the image of a chain ID, e.g.:
//
//	"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
//	  ─▶ daemonID("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
func daemonIDFromChainID(chainID string) (daemonID, error) {
	parsedDigest, err := digest.Parse(chainID)
	if err != nil || parsedDigest.Algorithm() != digest.SHA256 {
		return "", fmt.Errorf("invalid chain id %q: %w", chainID, errdefs.ErrInvalidArgument)
	}

	return daemonID(parsedDigest.Encoded()), nil
}

// daemonIDFromName returns the daemon ID of a daemon process name, e.g.:
//
//	"nydusd-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
//	  ─▶ daemonID("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
func daemonIDFromName(name string) (daemonID, bool) {
	hex, ok := strings.CutPrefix(name, daemonNamePrefix)
	if !ok {
		return "", false
	}

	return daemonIDFromHex(hex)
}

// daemonIDFromPreheatName returns the daemon ID of a preheat process name, e.g.:
//
//	"nydusd-preheat-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
//	  ─▶ daemonID("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
func daemonIDFromPreheatName(name string) (daemonID, bool) {
	hex, ok := strings.CutPrefix(name, preheatNamePrefix)
	if !ok {
		return "", false
	}

	return daemonIDFromHex(hex)
}

// daemonIDFromHex validates and returns the daemon ID of a 64-char lowercase
// sha256 hex string (such as a subdirectory name under
// /var/lib/nydus-snapshotter/nydusd/), e.g.:
//
//	"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
//	  ─▶ daemonID("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
func daemonIDFromHex(hex string) (daemonID, bool) {
	if digest.NewDigestFromEncoded(digest.SHA256, hex).Validate() != nil {
		return "", false
	}

	return daemonID(hex), true
}

// ChainID returns the chain ID of the image.
func (d daemonID) ChainID() string {
	return digest.NewDigestFromEncoded(digest.SHA256, string(d)).String()
}

// Name returns the process and cgroup name of the daemon.
func (d daemonID) Name() string {
	return daemonNamePrefix + string(d)
}

// PreheatName returns the process and cgroup name of the image's preheat.
func (d daemonID) PreheatName() string {
	return preheatNamePrefix + string(d)
}

// Short returns the ID prefix shown in mount sources.
func (d daemonID) Short() string {
	return string(d)[:min(len(d), shortIDLength)]
}
