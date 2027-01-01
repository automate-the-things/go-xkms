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

package signing_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// newMLDSAHandle generates an ML-DSA-65 key on the quantum backend and
// returns its handle and its public key as a crypto/mldsa key.
func newMLDSAHandle(t *testing.T) (crypto.Signer, *mldsa.PublicKey) {
	t.Helper()
	store, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	backend, err := quantum.New(store)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	attrs := &types.KeyAttributes{
		CN:                "signing-contract",
		KeyType:           types.KeyTypeSigning,
		StoreType:         types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	}
	_, err = backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	handle, err := backend.Signer(context.Background(), attrs)
	require.NoError(t, err)
	pub, err := handle.Public().(*quantum.MLDSAPublicKey).MLDSA()
	require.NoError(t, err)
	return handle, pub
}

// TestSigner_MLDSA: Signer hands an ML-DSA key the message itself, from the
// input or from BlobData, passes the context of *mldsa.Options on, and
// refuses a hash.
func TestSigner_MLDSA(t *testing.T) {
	handle, pub := newMLDSAHandle(t)
	signer, err := signing.NewSigner(handle)
	require.NoError(t, err)
	message := []byte("the whole message")

	sig, err := signer.Sign(rand.Reader, message, signing.NewSignerOpts(0))
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, nil), "the input is the message")

	sig, err = signer.Sign(rand.Reader, nil, signing.NewSignerOpts(0).WithBlobData(message))
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, nil), "the blob data is the message")

	inContext := &mldsa.Options{Context: "go-xkms test"}
	sig, err = signer.Sign(rand.Reader, message, inContext)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, inContext), "the context is passed on")
	require.Error(t, mldsa.Verify(pub, message, sig, nil), "the context is not dropped")

	digest := sha256.Sum256(message)
	_, err = signer.Sign(rand.Reader, digest[:], signing.NewSignerOpts(crypto.SHA256))
	require.ErrorIs(t, err, signing.ErrInvalidHashFunction, "a digest is refused")
	_, err = signer.Sign(rand.Reader, nil, signing.NewSignerOpts(crypto.SHA256).WithBlobData(message))
	require.ErrorIs(t, err, signing.ErrInvalidHashFunction, "blob data to hash first is refused")

	require.Equal(t, x509.MLDSA, signer.GetKeyAlgorithm())
	require.True(t, signer.SupportsHashAlgorithm(0))
	require.False(t, signer.SupportsHashAlgorithm(crypto.SHA256))
}

// TestVerify_MLDSA: Verify checks an ML-DSA signature over the message under
// the empty context, with the backend's public key and with the crypto/mldsa
// one, and refuses a hash.
func TestVerify_MLDSA(t *testing.T) {
	handle, pub := newMLDSAHandle(t)
	message := []byte("the whole message")
	sig, err := handle.Sign(rand.Reader, message, nil)
	require.NoError(t, err)
	inContext, err := handle.Sign(rand.Reader, message, &mldsa.Options{Context: "go-xkms test"})
	require.NoError(t, err)
	digest := sha256.Sum256(message)

	for name, key := range map[string]crypto.PublicKey{
		"backend key":      handle.Public(),
		"crypto/mldsa key": pub,
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, signing.Verify(key, 0, message, sig))
			require.ErrorIs(t, signing.Verify(key, 0, []byte("another message"), sig), signing.ErrVerificationFailed)
			require.ErrorIs(t, signing.Verify(key, 0, digest[:], sig), signing.ErrVerificationFailed)
			require.ErrorIs(t, signing.Verify(key, 0, message, inContext), signing.ErrVerificationFailed)
			require.ErrorIs(t, signing.Verify(key, crypto.SHA256, digest[:], sig), signing.ErrInvalidHashFunction)
			require.ErrorIs(t, signing.Verify(key, 0, message, nil), signing.ErrSignatureRequired)
		})
	}

	require.ErrorIs(t, signing.Verify((*mldsa.PublicKey)(nil), 0, message, sig), signing.ErrPublicKeyRequired)
	require.ErrorIs(t, signing.Verify(&quantum.MLDSAPublicKey{}, 0, message, sig), signing.ErrVerificationFailed,
		"a backend key that is no ML-DSA key")
}

// TestMLDSAPublicKey: the backend's public key and the crypto/mldsa one are
// taken, and nothing else is.
func TestMLDSAPublicKey(t *testing.T) {
	handle, pub := newMLDSAHandle(t)
	for name, key := range map[string]crypto.PublicKey{
		"backend key":      handle.Public(),
		"crypto/mldsa key": pub,
	} {
		got, err := signing.MLDSAPublicKey(key)
		require.NoError(t, err, name)
		require.True(t, pub.Equal(got), name)
	}

	for name, tc := range map[string]struct {
		key  crypto.PublicKey
		want error
	}{
		"nil":                      {nil, signing.ErrPublicKeyRequired},
		"nil crypto/mldsa key":     {(*mldsa.PublicKey)(nil), signing.ErrPublicKeyRequired},
		"nil backend key":          {(*quantum.MLDSAPublicKey)(nil), signing.ErrUnsupportedAlgorithm},
		"backend key of no ML-DSA": {&quantum.MLDSAPublicKey{}, signing.ErrUnsupportedAlgorithm},
		"Ed25519 key":              {make(ed25519.PublicKey, ed25519.PublicKeySize), signing.ErrUnsupportedAlgorithm},
	} {
		got, err := signing.MLDSAPublicKey(tc.key)
		require.ErrorIs(t, err, tc.want, name)
		require.Nil(t, got, name)
	}
}

// TestVerifyMLDSA: the signature is checked over the whole message and under
// the context it was made with.
func TestVerifyMLDSA(t *testing.T) {
	handle, pub := newMLDSAHandle(t)
	message := []byte("the whole message")
	for _, mldsaContext := range []string{"", "go-xkms test"} {
		sig, err := handle.Sign(rand.Reader, message, &mldsa.Options{Context: mldsaContext})
		require.NoError(t, err)
		require.NoError(t, signing.VerifyMLDSA(handle.Public(), message, sig, mldsaContext))
		require.NoError(t, signing.VerifyMLDSA(pub, message, sig, mldsaContext))
		require.ErrorIs(t, signing.VerifyMLDSA(pub, message, sig, "another context"), signing.ErrVerificationFailed)
		require.ErrorIs(t, signing.VerifyMLDSA(pub, []byte("another message"), sig, mldsaContext), signing.ErrVerificationFailed)
		require.ErrorIs(t, signing.VerifyMLDSA(pub, message, nil, mldsaContext), signing.ErrSignatureRequired)
		require.ErrorIs(t, signing.VerifyMLDSA(nil, message, sig, mldsaContext), signing.ErrPublicKeyRequired)
		require.ErrorIs(t, signing.VerifyMLDSA(pub, message, sig, strings.Repeat("c", 256)), signing.ErrInvalidSignerOpts)
	}
}
