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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// SignEncodingKeyID names the P-256 key every SignEncodingCase signs with.
const SignEncodingKeyID = "signer"

// SignEncodingCase is one backend that signs with ECDSA, on its simulator,
// mock or fake.
type SignEncodingCase struct {
	Backend string
	// HoldsKey is set when the fake already holds SignEncodingKeyID;
	// otherwise the service generates it.
	HoldsKey bool
	Provider func(t *testing.T) types.KeyProvider
}

// SignEncodingCases holds the backends of the default build; the file of each
// backend behind a build tag appends its own, and the phone backend, which
// imports this package, joins from the external test package.
var SignEncodingCases = []SignEncodingCase{
	{Backend: "software", Provider: func(t *testing.T) types.KeyProvider {
		factory, ok := GetBackendFactory(BackendSoftware)
		require.True(t, ok)
		provider, err := factory(map[string]interface{}{"key_dir": "memory"})
		require.NoError(t, err)
		return provider
	}},
}

// NewSignEncodingKey returns a P-256 key for a fake and its public key in PKIX
// DER.
func NewSignEncodingKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return key, der
}

// signEncodingPublicKey reads the public key of SignEncodingKeyID from svc.
func signEncodingPublicKey(t *testing.T, svc *XKMSService, backend string) *ecdsa.PublicKey {
	t.Helper()
	info, err := svc.GetKey(context.Background(), backend, SignEncodingKeyID)
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(info.PublicKeyPEM))
	require.NotNil(t, block)
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	pub, ok := parsed.(*ecdsa.PublicKey)
	require.True(t, ok, "got %T", parsed)
	return pub
}

// The service's ECDSA signature is ASN.1 DER whichever backend holds the key.
func TestSign_ECDSASignatureIsDER(t *testing.T) {
	for _, tc := range SignEncodingCases {
		t.Run(tc.Backend, func(t *testing.T) {
			ctx := context.Background()
			Reset()
			t.Cleanup(Reset)
			b, err := New(&BackendConfig{Backend: tc.Provider(t), CertStorage: storage.New()})
			require.NoError(t, err)
			require.NoError(t, Initialize(&ServiceConfig{
				KeyUseAudit:    audittest.Discard{},
				Backends:       map[string]Backend{tc.Backend: b},
				DefaultBackend: tc.Backend,
			}))
			svc, err := Get()
			require.NoError(t, err)
			wireKeyVersionStore(t)
			if !tc.HoldsKey {
				_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
					Backend: tc.Backend, KeyID: SignEncodingKeyID, KeyType: "signing", Algorithm: "ECDSA", Curve: "P-256",
				})
				require.NoError(t, err)
			}

			data := []byte("header.claims")
			resp, err := svc.Sign(ctx, &transport.SignRequest{
				Backend: tc.Backend, KeyID: SignEncodingKeyID, Data: data, Hash: "SHA-256",
			})
			require.NoError(t, err)

			var sig struct{ R, S *big.Int }
			rest, err := asn1.Unmarshal(resp.Signature, &sig)
			require.NoError(t, err, "the signature is not DER: %x", resp.Signature)
			assert.Empty(t, rest)
			digest := sha256.Sum256(data)
			assert.True(t, ecdsa.VerifyASN1(signEncodingPublicKey(t, svc, tc.Backend), digest[:], resp.Signature))
		})
	}
}

// reencodingProvider hands out signers whose reply encode rewrites, as a
// backend that does not convert its device's answer would.
type reencodingProvider struct {
	types.KeyProvider
	encode *func(r, s *big.Int) []byte
}

func (p reencodingProvider) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	signer, err := p.KeyProvider.Signer(ctx, attrs)
	if err != nil {
		return nil, err
	}
	return reencodingSigner{Signer: signer, encode: *p.encode}, nil
}

type reencodingSigner struct {
	crypto.Signer
	encode func(r, s *big.Int) []byte
}

func (s reencodingSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	der, err := s.Signer.Sign(random, digest, opts)
	if err != nil {
		return nil, err
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, err
	}
	return s.encode(sig.R, sig.S), nil
}

// A backend's ECDSA reply that is not the DER form is refused, never returned
// and never converted.
func TestSign_ECDSAReplyInAnotherEncodingRefused(t *testing.T) {
	marshal := func(v interface{}) []byte {
		out, err := asn1.Marshal(v)
		require.NoError(t, err)
		return out
	}
	der := func(r, s *big.Int) []byte { return marshal(struct{ R, S *big.Int }{r, s}) }
	order := elliptic.P256().Params().N

	encode := der
	svc := setupWrappedProviderService(t, func(p types.KeyProvider) types.KeyProvider {
		return reencodingProvider{KeyProvider: p, encode: &encode}
	})
	ctx := context.Background()
	_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: SignEncodingKeyID, KeyType: "signing", Algorithm: "ECDSA", Curve: "P-256",
	})
	require.NoError(t, err)
	sign := func() (*transport.SignResponse, error) {
		return svc.Sign(ctx, &transport.SignRequest{
			Backend: "software", KeyID: SignEncodingKeyID, Data: []byte("header.claims"), Hash: "SHA-256",
		})
	}

	_, err = sign()
	require.NoError(t, err, "the same signer answering in DER is accepted")

	for name, reply := range map[string]func(r, s *big.Int) []byte{
		"raw r || s": func(r, s *big.Int) []byte {
			out := make([]byte, 64)
			r.FillBytes(out[:32])
			s.FillBytes(out[32:])
			return out
		},
		"empty":         func(_, _ *big.Int) []byte { return nil },
		"trailing byte": func(r, s *big.Int) []byte { return append(der(r, s), 0) },
		"truncated": func(r, s *big.Int) []byte {
			out := der(r, s)
			return out[:len(out)-1]
		},
		"r alone":       func(r, _ *big.Int) []byte { return marshal(struct{ R *big.Int }{r}) },
		"third integer": func(r, s *big.Int) []byte { return marshal(struct{ R, S, X *big.Int }{r, s, r}) },
		"padded integer": func(_, _ *big.Int) []byte {
			return []byte{0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01}
		},
		"long-form length": func(_, _ *big.Int) []byte {
			return []byte{0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}
		},
		"zero r":         func(_, s *big.Int) []byte { return der(new(big.Int), s) },
		"negative s":     func(r, s *big.Int) []byte { return der(r, new(big.Int).Neg(s)) },
		"r at the order": func(_, s *big.Int) []byte { return der(order, s) },
		"s at the order": func(r, _ *big.Int) []byte { return der(r, order) },
	} {
		t.Run(name, func(t *testing.T) {
			encode = reply
			resp, err := sign()
			require.ErrorIs(t, err, ErrSignatureEncoding)
			require.ErrorIs(t, err, ErrSigningFailed)
			assert.Nil(t, resp)
		})
	}
}

// stubSigner reports public and answers every Sign with reply, counting the
// calls.
type stubSigner struct {
	public crypto.PublicKey
	reply  []byte
	calls  int
}

func (s *stubSigner) Public() crypto.PublicKey { return s.public }

func (s *stubSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	s.calls++
	return s.reply, nil
}

// noParamsCurve is a curve that names no parameters.
type noParamsCurve struct{ elliptic.Curve }

func (noParamsCurve) Params() *elliptic.CurveParams { return nil }

// A key listed as ECDSA whose signer reports no public key with a curve order
// is refused: r and s would have no upper bound. The signature itself is DER.
func TestSign_ECDSAKeyWithoutACurveOrderRefused(t *testing.T) {
	key, _ := NewSignEncodingKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("header.claims"))
	der, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	attrs := &types.KeyAttributes{CN: SignEncodingKeyID, KeyAlgorithm: x509.ECDSA}
	req := &transport.SignRequest{Data: []byte("header.claims"), Hash: "SHA-256"}

	good := &stubSigner{public: &key.PublicKey, reply: der}
	_, err = signWithSigner(good, attrs, req)
	require.NoError(t, err, "the same signature is accepted from a signer that reports its key")

	for name, public := range map[string]crypto.PublicKey{
		"RSA key":               &rsaKey.PublicKey,
		"Ed25519 key":           edPub,
		"ML-DSA key":            mldsaKey.PublicKey(),
		"nil key":               nil,
		"typed nil key":         (*ecdsa.PublicKey)(nil),
		"key without a curve":   &ecdsa.PublicKey{},
		"curve without params":  &ecdsa.PublicKey{Curve: noParamsCurve{}},
		"curve without order":   &ecdsa.PublicKey{Curve: &elliptic.CurveParams{}},
		"typed nil curve value": &ecdsa.PublicKey{Curve: (*elliptic.CurveParams)(nil)},
	} {
		t.Run(name, func(t *testing.T) {
			signer := &stubSigner{public: public, reply: der}
			resp, err := signWithSigner(signer, attrs, req)
			require.ErrorIs(t, err, ErrSignatureEncoding)
			require.ErrorIs(t, err, ErrSigningFailed)
			assert.Nil(t, resp)
			assert.Zero(t, signer.calls, "the signer signed")

			require.ErrorIs(t, checkECDSASignatureEncoding(der, x509.ECDSA, public), ErrSignatureEncoding)
		})
	}
	// The type of the public key alone says ECDSA too.
	require.ErrorIs(t, checkECDSASignatureEncoding(der, x509.UnknownPublicKeyAlgorithm, &ecdsa.PublicKey{}), ErrSignatureEncoding)
}

// opaqueKey is a public key that is a token's handle: it names its algorithm
// and holds no key material, as the PKCS#11 backend's ML-DSA key.
type opaqueKey struct{ algorithm string }

func (k *opaqueKey) Algorithm() string { return k.algorithm }

// A stale listing names another family than the key the signer holds: the
// signer is refused before it signs, so its bytes never leave under the
// listed algorithm.
func TestSign_SignerOfAnotherFamilyRefused(t *testing.T) {
	key, _ := NewSignEncodingKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)

	ed := &types.KeyAttributes{CN: SignEncodingKeyID, KeyAlgorithm: x509.Ed25519}
	rsaAttrs := &types.KeyAttributes{CN: SignEncodingKeyID, KeyAlgorithm: x509.RSA}
	pq := &types.KeyAttributes{CN: SignEncodingKeyID, QuantumAttributes: &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44}}
	raw := make([]byte, 64) // the raw r || s of P-256 is as long as an Ed25519 signature
	raw[31], raw[63] = 1, 1

	for name, tc := range map[string]struct {
		attrs  *types.KeyAttributes
		public crypto.PublicKey
	}{
		"Ed25519 listed, ECDSA held":           {ed, &key.PublicKey},
		"Ed25519 listed, typed nil ECDSA held": {ed, (*ecdsa.PublicKey)(nil)},
		"Ed25519 listed, RSA held":             {ed, &rsaKey.PublicKey},
		"RSA listed, Ed25519 held":             {rsaAttrs, edPub},
		"RSA listed, ML-DSA held":              {rsaAttrs, mldsaKey.PublicKey()},
		"RSA listed, ECDSA held":               {rsaAttrs, &key.PublicKey},
		"RSA listed, typed nil ECDSA held":     {rsaAttrs, (*ecdsa.PublicKey)(nil)},
		"ML-DSA listed, ECDSA held":            {pq, &key.PublicKey},
		"ML-DSA listed, Ed25519 held":          {pq, edPub},
		"Ed25519 listed, opaque ML-DSA held":   {ed, &opaqueKey{"ML-DSA-44"}},
		"RSA listed, opaque ML-DSA held":       {rsaAttrs, &opaqueKey{"ML-DSA-65"}},
		"RSA listed, opaque family name held":  {rsaAttrs, &opaqueKey{"ML-DSA"}},
		"Ed25519 listed, opaque ML-KEM held":   {ed, &opaqueKey{"ML-KEM-768"}},
		"RSA listed, opaque ML-KEM held":       {rsaAttrs, &opaqueKey{"ML-KEM-768"}},
		"ML-DSA listed, opaque ML-KEM held":    {pq, &opaqueKey{"ML-KEM-768"}},
	} {
		t.Run(name, func(t *testing.T) {
			signer := &stubSigner{public: tc.public, reply: raw}
			resp, err := signWithSigner(signer, tc.attrs, &transport.SignRequest{Data: []byte("header.claims"), Hash: "SHA-256"})
			require.ErrorIs(t, err, keyversion.ErrVersionConflict)
			assert.Nil(t, resp)
			assert.Zero(t, signer.calls, "the signer signed")
		})
	}

	for name, tc := range map[string]struct {
		attrs  *types.KeyAttributes
		public crypto.PublicKey
	}{
		"Ed25519": {ed, edPub},
		"RSA":     {rsaAttrs, &rsaKey.PublicKey},
		"ML-DSA":  {pq, mldsaKey.PublicKey()},

		"opaque ML-DSA-44": {pq, &opaqueKey{"ML-DSA-44"}},
		"opaque ML-DSA-65": {pq, &opaqueKey{"ML-DSA-65"}},
		"opaque ML-DSA-87": {pq, &opaqueKey{"ML-DSA-87"}},
		// A token's key under an identifier of another tool names the family.
		"opaque ML-DSA": {pq, &opaqueKey{"ML-DSA"}},
		"type unnamed":  {ed, struct{}{}},
		"no public key": {rsaAttrs, nil},
	} {
		t.Run(name+" listed and held", func(t *testing.T) {
			signer := &stubSigner{public: tc.public, reply: raw}
			resp, err := signWithSigner(signer, tc.attrs, &transport.SignRequest{Data: []byte("header.claims"), Hash: "SHA-256"})
			require.NoError(t, err)
			assert.Equal(t, raw, resp.Signature)
			assert.Equal(t, 1, signer.calls)
		})
	}
}
