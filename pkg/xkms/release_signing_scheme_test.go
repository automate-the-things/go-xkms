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

package xkms

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
)

// A repository signer returns an RSA signature only when it has the padding,
// hash and PSS salt length the caller asked for: a backend key that fixes
// another padding or salt length gives a signature the caller's verifier
// rejects.
func TestSignatureFromKey_HoldsTheRequestedRSAScheme(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("release"))
	pkcs1, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	pssHashSalt, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	require.NoError(t, err)
	pssMaxSalt, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
	require.NoError(t, err)
	// Shorter than the hash: the module caps the automatic length at the hash
	// length, so only an explicit one differs from it in every FIPS mode.
	pssShortSalt, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 20})
	require.NoError(t, err)

	pssEqualsHash := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash}
	pssAuto := &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthAuto}

	require.True(t, signatureFromKey(&key.PublicKey, digest[:], pkcs1, crypto.SHA256))
	require.True(t, signatureFromKey(&key.PublicKey, digest[:], pssHashSalt, pssEqualsHash))
	require.True(t, signatureFromKey(&key.PublicKey, digest[:], pssMaxSalt, pssAuto))

	require.False(t, signatureFromKey(&key.PublicKey, digest[:], pkcs1, pssEqualsHash), "PKCS#1 v1.5 where PSS was asked")
	require.False(t, signatureFromKey(&key.PublicKey, digest[:], pssHashSalt, crypto.SHA256), "PSS where PKCS#1 v1.5 was asked")
	require.False(t, signatureFromKey(&key.PublicKey, digest[:], pssShortSalt, pssEqualsHash), "PSS with another salt length")
}
