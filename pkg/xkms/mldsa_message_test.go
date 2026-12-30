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

package xkms

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The tests in this file run Sign and Verify with the ML-DSA key peMLDSA
// makes on the real quantum backend: the key signs the message, never a
// digest of it (#3509 slice 1).

// pqAttrs names the key peMLDSA generates.
func pqAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{
		CN: "pq", KeyType: types.KeyTypeSigning, StoreType: types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65},
	}
}

// pqPublicKey returns the public key of the key peMLDSA generates.
func pqPublicKey(t *testing.T, svc *XKMSService) *mldsa.PublicKey {
	t.Helper()
	key, err := svc.backends["quantum"].GetKey(context.Background(), pqAttrs())
	require.NoError(t, err)
	pub, err := key.(crypto.Signer).Public().(mldsaPublicKey).MLDSA()
	require.NoError(t, err)
	return pub
}

// TestSignVerify_MLDSA_SignsMessage: the service signs an ML-DSA key's
// request data whole, whatever hash the request names, and reports no hash;
// any FIPS 204 verifier accepts the signature over the message.
func TestSignVerify_MLDSA_SignsMessage(t *testing.T) {
	e, _ := peMLDSA(t)
	pub := pqPublicKey(t, e.svc)
	message := []byte("the whole message")
	digest := sha256.Sum256(message)

	for _, hash := range []string{"", "NONE", "SHA-256"} {
		t.Run("hash "+hash, func(t *testing.T) {
			resp, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message, Hash: hash})
			require.NoError(t, err)
			require.NoError(t, mldsa.Verify(pub, message, resp.Signature, nil), "the signature covers the message")
			assert.Empty(t, resp.Hash, "ML-DSA hashes nothing first")

			got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{
				Backend: "quantum", KeyID: "pq", Data: message, Signature: resp.Signature, Hash: hash,
			})
			require.NoError(t, err)
			assert.True(t, got.Valid)
			got, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{
				Backend: "quantum", KeyID: "pq", Data: digest[:], Signature: resp.Signature, Hash: "NONE",
			})
			require.NoError(t, err)
			assert.False(t, got.Valid, "the signature does not cover the digest")
		})
	}
}

// TestSignVerify_MLDSA_DigestRefused: a request that says its data is a
// digest is refused for an ML-DSA key, on both verbs.
func TestSignVerify_MLDSA_DigestRefused(t *testing.T) {
	e, _ := peMLDSA(t)
	digest := sha256.Sum256([]byte("a message hashed by the caller"))

	_, err := e.svc.Sign(context.Background(), &transport.SignRequest{
		Backend: "quantum", KeyID: "pq", Data: digest[:], Hash: "SHA-256", DataIsDigest: true,
	})
	require.ErrorIs(t, err, ErrInvalidHashFunction)

	_, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{
		Backend: "quantum", KeyID: "pq", Data: digest[:], Signature: []byte("signature"), Hash: "SHA-256", DataIsDigest: true,
	})
	require.ErrorIs(t, err, ErrInvalidHashFunction)
}

// TestVerify_MLDSA_OpaqueKeyTakesMessage: an ML-DSA key whose public half is
// an opaque handle is checked by its backend over the message.
func TestVerify_MLDSA_OpaqueKeyTakesMessage(t *testing.T) {
	e, _ := peMLDSA(t)
	message := []byte("the whole message")
	key, err := e.svc.backends["quantum"].GetKey(context.Background(), pqAttrs())
	require.NoError(t, err)
	sig, err := key.(crypto.Signer).Sign(nil, message, crypto.Hash(0))
	require.NoError(t, err)
	e.svc.backends["quantum"] = opaqueBackend{Backend: e.svc.backends["quantum"]}

	resp, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "quantum", KeyID: "pq", Data: message, Signature: sig})
	require.NoError(t, err)
	assert.True(t, resp.Valid)

	signed, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message})
	require.NoError(t, err)
	resp, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "quantum", KeyID: "pq", Data: message, Signature: signed.Signature})
	require.NoError(t, err)
	assert.True(t, resp.Valid)
}

// exportableKey is a token's ML-DSA public key: an object handle whose value
// can also be read, as the PKCS#11 backend returns it.
type exportableKey struct{ public *mldsa.PublicKey }

func (k exportableKey) MLDSA() (*mldsa.PublicKey, error) { return k.public, nil }

// exportableSigner is a key whose public half is an exportableKey.
type exportableSigner struct {
	crypto.Signer
	public exportableKey
}

func (s exportableSigner) Public() crypto.PublicKey { return s.public }

// exportableBackend is opaqueBackend for keys whose public half can be read.
type exportableBackend struct {
	opaqueBackend
	public *mldsa.PublicKey
}

func (b exportableBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := b.Backend.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return exportableSigner{Signer: key.(crypto.Signer), public: exportableKey{public: b.public}}, nil
}

// TestVerify_MLDSA_BackendRefusalReachesCaller: the backend checks a signature
// with a key it holds, also when the public value can be read. A backend that
// refuses to verify with the key is reported, not replaced by a check here.
func TestVerify_MLDSA_BackendRefusalReachesCaller(t *testing.T) {
	e, _ := peMLDSA(t)
	message := []byte("the whole message")
	signed, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message})
	require.NoError(t, err)
	refused := errors.New("the key does not permit verification")
	held := exportableBackend{opaqueBackend: opaqueBackend{Backend: e.svc.backends["quantum"]}, public: pqPublicKey(t, e.svc)}
	request := &transport.VerifyRequest{Backend: "quantum", KeyID: "pq", Data: message, Signature: signed.Signature}

	e.svc.backends["quantum"] = held
	resp, err := e.svc.Verify(context.Background(), request)
	require.NoError(t, err)
	assert.True(t, resp.Valid, "a backend that verifies accepts the signature")

	held.fault = refused
	e.svc.backends["quantum"] = held
	resp, err = e.svc.Verify(context.Background(), request)
	require.ErrorIs(t, err, refused)
	require.ErrorIs(t, err, ErrVerificationFailed)
	assert.Nil(t, resp)
}

// namedKeyBackend finds the ML-DSA key by its name alone: a key ID string
// carries no quantum attributes, so the backend it names has to add them.
type namedKeyBackend struct{ Backend }

func (b namedKeyBackend) GetKey(ctx context.Context, _ *types.KeyAttributes) (crypto.PrivateKey, error) {
	return b.Backend.GetKey(ctx, pqAttrs())
}

func (b namedKeyBackend) Signer(ctx context.Context, _ *types.KeyAttributes) (crypto.Signer, error) {
	return b.Backend.Signer(ctx, pqAttrs())
}

// TestSignVerifyKID_MLDSA_SignsMessage: the package-level Sign and Verify,
// which name the key by key ID, sign and verify the message itself. The record
// kept for a blob holds a digest of the message, never the message, and the
// integrity check accepts the recorded blob and refuses another one the key
// signed too.
func TestSignVerifyKID_MLDSA_SignsMessage(t *testing.T) {
	e, _ := peMLDSA(t)
	pub := pqPublicKey(t, e.svc)
	e.svc.backends["quantum"] = namedKeyBackend{e.svc.backends["quantum"]}
	ctx := context.Background()
	const kid = "quantum:signing::pq"
	message := []byte("the whole message")

	sig, err := Sign(ctx, kid, message, &SignOptions{BlobCN: "blob"})
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, message, sig, nil), "the signature covers the message")

	require.NoError(t, Verify(ctx, kid, message, sig, nil))
	require.NoError(t, Verify(ctx, kid, message, sig, &types.VerifyOpts{Hash: crypto.SHA256, BlobCN: "blob", IntegrityCheck: true}))
	require.Error(t, Verify(ctx, kid, []byte("another message"), sig, nil))

	recorded, recordedSig, err := e.svc.backends["quantum"].SignerStore().GetSignature(&store.SignerOpts{KeyAttributes: pqAttrs(), BlobCN: "blob"})
	require.NoError(t, err)
	want := sha256.Sum256(message)
	assert.Equal(t, want[:], recorded, "the record holds the digest of the message")
	assert.Equal(t, sig, recordedSig)

	other := []byte("another message")
	otherSig, err := Sign(ctx, kid, other, nil)
	require.NoError(t, err)
	err = Verify(ctx, kid, other, otherSig, &types.VerifyOpts{BlobCN: "blob", IntegrityCheck: true})
	require.ErrorIs(t, err, types.ErrIntegrityCheckFailed)
	err = Verify(ctx, kid, message, sig, &types.VerifyOpts{IntegrityCheck: true})
	require.ErrorIs(t, err, types.ErrBlobCNRequired)
}

// TestSignVerify_MLDSA_EmptyMessage: an empty message is a message to ML-DSA
// (FIPS 204), so it signs and verifies.
func TestSignVerify_MLDSA_EmptyMessage(t *testing.T) {
	e, _ := peMLDSA(t)
	pub := pqPublicKey(t, e.svc)

	signed, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq"})
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, nil, signed.Signature, nil))

	got, err := e.svc.Verify(context.Background(), &transport.VerifyRequest{Backend: "quantum", KeyID: "pq", Signature: signed.Signature})
	require.NoError(t, err)
	assert.True(t, got.Valid)
	got, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{
		Backend: "quantum", KeyID: "pq", Data: []byte("not empty"), Signature: signed.Signature,
	})
	require.NoError(t, err)
	assert.False(t, got.Valid, "the signature covers the empty message only")
}

// TestSignVerify_MLDSA_UnknownHashRefused: ML-DSA applies no hash, but a
// request that names one the service does not know is refused on both verbs.
func TestSignVerify_MLDSA_UnknownHashRefused(t *testing.T) {
	e, _ := peMLDSA(t)
	message := []byte("the whole message")
	signed, err := e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message})
	require.NoError(t, err)

	_, err = e.svc.Sign(context.Background(), &transport.SignRequest{Backend: "quantum", KeyID: "pq", Data: message, Hash: "SHA-265"})
	require.ErrorIs(t, err, ErrInvalidHashFunction)
	_, err = e.svc.Verify(context.Background(), &transport.VerifyRequest{
		Backend: "quantum", KeyID: "pq", Data: message, Signature: signed.Signature, Hash: "SHA-265",
	})
	require.ErrorIs(t, err, ErrInvalidHashFunction)
}
