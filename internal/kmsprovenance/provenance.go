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

// Package kmsprovenance carries the proof that a signing key is held by a
// key store, minted only by go-xkms's own backends.
//
// A Key binds the store type a backend reports to the backend's own signer.
// Its fields are unexported and this package is internal, so only code in
// the go-xkms tree can mint one, and TestNew_CalledOnlyByTheBackendSigners
// keeps the callers to the TPM, PKCS#11 and cloud KMS backend signers, the
// XKMS service's repository signer and the Go SDK's XKMSSigner, which names
// a store only over the SDK's own transports to an xkms server. A signer built outside the tree
// cannot claim a store: it can only hand on a Key a backend minted, and
// then that backend's signer, never the caller's, does the signing.
package kmsprovenance

import (
	"crypto"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Key is a backend's statement that signer's key is held by a store of
// type store. The zero Key names no store and no signer.
type Key struct {
	store  types.StoreType
	signer crypto.Signer
}

// New returns the Key for a signer whose backend reports store. Call it
// only with the store type the backend itself reports and the signer that
// signs through that backend.
func New(store types.StoreType, signer crypto.Signer) Key {
	return Key{store: store, signer: signer}
}

// Store returns the store type the backend reported.
func (k Key) Store() types.StoreType {
	return k.store
}

// Signer returns the backend's signer: the one that signs with the key.
func (k Key) Signer() crypto.Signer {
	return k.signer
}
