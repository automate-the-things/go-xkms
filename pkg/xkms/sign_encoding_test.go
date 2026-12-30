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
	"crypto/elliptic"
	"crypto/rand"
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
