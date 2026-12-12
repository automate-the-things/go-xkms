// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package image

import "crypto"

// UnsupportedRSAKeyError reports a repository RSA key that cannot sign an
// image envelope: image verification checks RSA envelopes as PKCS#1 v1.5
// over a digest made with Hash, and the key's backend fixes another padding
// or another hash. It matches ErrUnsupportedKey.
type UnsupportedRSAKeyError struct {
	Hash crypto.Hash
}

// Error implements the error interface.
func (e *UnsupportedRSAKeyError) Error() string {
	return "image: unsupported key type: the repository's RSA key does not sign PKCS#1 v1.5 with " + e.Hash.String()
}

// Unwrap returns ErrUnsupportedKey.
func (e *UnsupportedRSAKeyError) Unwrap() error { return ErrUnsupportedKey }
