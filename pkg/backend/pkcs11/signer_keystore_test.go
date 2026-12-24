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

//go:build pkcs11

package pkcs11

import (
	"crypto"
	"crypto/elliptic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// kmsSigner is pkg/image's KMSSigner, restated here because pkg/image
// imports this package: a crypto.Signer whose backend proves the store of
// its key (KMSKey). KeyStore is the store the proof carries.
type kmsSigner interface {
	crypto.Signer
	KeyStore() types.StoreType
	KMSKey() kmsprovenance.Key
}

// TestSigners_NameThePKCS11Store proves every signer this backend returns
// names the PKCS#11 store, which pkg/image accepts as a KMS (IsKMSStore), so
// a token's key signs images and requests code-signing certificates.
func TestSigners_NameThePKCS11Store(t *testing.T) {
	b := newProvisionedBackend(t, "keystore")
	signers := map[string]crypto.Signer{
		"ECDSA":   newECDSATestSigner(t, b, "keystore-ecdsa", elliptic.P256()),
		"RSA":     newRSATestSigner(t, b, "keystore-rsa"),
		"Ed25519": &pkcs11Ed25519Signer{},
		"ML-DSA":  &pkcs11MLDSASigner{},
	}
	for name, signer := range signers {
		t.Run(name, func(t *testing.T) {
			held, ok := signer.(kmsSigner)
			require.True(t, ok, "%T names the store that holds its key", signer)
			require.Equal(t, types.StorePKCS11, held.KeyStore())
			require.Equal(t, types.StorePKCS11, held.KMSKey().Store(), "the backend's proof names the PKCS#11 store")
			require.Same(t, signer, held.KMSKey().Signer(), "the proof signs through the backend's own signer")
		})
	}
}
