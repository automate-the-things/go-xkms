// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

// Package ecdhkdf holds the key derivation step the ECDH backends share,
// without making it part of the public backend API.
package ecdhkdf

import "github.com/jeremyhahn/go-xkms/pkg/types"

// Derive derives a key from an ECDH shared secret using the canonical KDF
// implementation in pkg/crypto/kdf, reached through types.KDFParams.Derive.
// Nil params return errNilParams, the calling backend's own error value.
func Derive(sharedSecret []byte, params *types.KDFParams, errNilParams error) ([]byte, error) {
	if params == nil {
		return nil, errNilParams
	}
	return params.Derive(sharedSecret)
}
