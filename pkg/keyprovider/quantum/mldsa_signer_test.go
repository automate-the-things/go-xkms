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

package quantum

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newMLDSASigner generates an ML-DSA key of algo on the real backend and
// returns its signer and its public key.
func newMLDSASigner(t *testing.T, algo types.QuantumAlgorithm) (crypto.Signer, *mldsa.PublicKey) {
	t.Helper()
	qb, _ := newTestBackend(t)
	t.Cleanup(func() { _ = qb.Close() })
	attrs := mldsaAttrs("contract-"+string(algo), algo)
	_, err := qb.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	signer, err := qb.Signer(context.Background(), attrs)
	require.NoError(t, err)
	pub, err := signer.Public().(*MLDSAPublicKey).MLDSA()
	require.NoError(t, err)
	return signer, pub
}

// TestMLDSASigner_Context: the signer signs the message under the context
// its options carry, and under the empty context when they carry none.
func TestMLDSASigner_Context(t *testing.T) {
	message := []byte("the whole message")
	for _, algo := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
	} {
		t.Run(string(algo), func(t *testing.T) {
			signer, pub := newMLDSASigner(t, algo)

			withContext := &mldsa.Options{Context: "go-xkms test"}
			sig, err := signer.Sign(rand.Reader, message, withContext)
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, message, sig, withContext), "the signature verifies under its context")
			require.Error(t, mldsa.Verify(pub, message, sig, nil), "the signature must not verify under the empty context")
			require.Error(t, mldsa.Verify(pub, message, sig, &mldsa.Options{Context: "another"}), "the signature must not verify under another context")

			for name, opts := range map[string]crypto.SignerOpts{
				"nil options":       nil,
				"zero hash":         crypto.Hash(0),
				"empty context":     &mldsa.Options{},
				"nil mldsa options": (*mldsa.Options)(nil),
			} {
				sig, err := signer.Sign(rand.Reader, message, opts)
				require.NoError(t, err, name)
				require.NoError(t, mldsa.Verify(pub, message, sig, nil), "%s: the signature verifies under the empty context", name)
			}

			_, err = signer.Sign(rand.Reader, message, &mldsa.Options{Context: strings.Repeat("c", 256)})
			require.Error(t, err, "FIPS 204 bounds a context at 255 bytes")
		})
	}
}

// TestMLDSASigner_RefusesHash: options that name a hash say the input is a
// digest, which an ML-DSA key does not sign.
func TestMLDSASigner_RefusesHash(t *testing.T) {
	signer, _ := newMLDSASigner(t, types.QuantumAlgorithmMLDSA65)
	digest := sha256.Sum256([]byte("the whole message"))

	for _, opts := range []crypto.SignerOpts{crypto.SHA256, crypto.SHA512, crypto.MLDSAMu} {
		sig, err := signer.Sign(rand.Reader, digest[:], opts)
		require.ErrorIs(t, err, ErrSigningFailed, "hash %v", opts.HashFunc())
		require.Nil(t, sig)
	}
}
