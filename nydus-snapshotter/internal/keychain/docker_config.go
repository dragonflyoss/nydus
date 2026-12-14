/*
 * Copyright (c) 2026. Nydus Developers. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

package keychain

import (
	"encoding/base64"
	"errors"
	"strings"
)

// dockerConfigJSON is a docker config.json, also the .dockerconfigjson key of
// a kubernetes.io/dockerconfigjson secret.
type dockerConfigJSON struct {
	// Auths holds the credentials by registry.
	Auths map[string]authConfig `json:"auths"`

	// CredsStore names a credential helper for every registry, unsupported.
	CredsStore string `json:"credsStore,omitempty"`

	// CredHelpers names a credential helper per registry, unsupported.
	CredHelpers map[string]string `json:"credHelpers,omitempty"`
}

// authConfig is an entry of a docker config's auths.
type authConfig struct {
	// Username is the registry user name.
	Username string `json:"username,omitempty"`

	// Password is the registry password.
	Password string `json:"password,omitempty"`

	// Auth is the base64 username:password, preferred over Username and
	// Password.
	Auth string `json:"auth,omitempty"`

	// IdentityToken is an OAuth refresh token, unsupported.
	IdentityToken string `json:"identitytoken,omitempty"`

	// RegistryToken is a bearer token, unsupported.
	RegistryToken string `json:"registrytoken,omitempty"`
}

// decode decodes the auth field, padded or not, into a username and a
// password.
func (a *authConfig) decode() (username, password string, err error) {
	raw := strings.TrimSpace(a.Auth)
	encoding := base64.RawStdEncoding
	if strings.HasSuffix(raw, "=") {
		encoding = base64.StdEncoding
	}

	decoded, err := encoding.DecodeString(raw)
	if err != nil {
		return "", "", err
	}

	username, password, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return "", "", errors.New("auth is not in username:password format")
	}

	return username, password, nil
}
