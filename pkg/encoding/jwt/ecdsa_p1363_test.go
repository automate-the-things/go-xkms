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

package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

// derSig encodes r and s as an ASN.1 ECDSA-Sig-Value.
func derSig(t *testing.T, r, s *big.Int) []byte {
	t.Helper()
	out, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	require.NoError(t, err)
	return out
}

func TestECDSASignatureToP1363_ValidDER(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("payload"))
	sig, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	raw, err := ECDSASignatureToP1363(sig, key.Public())
	require.NoError(t, err)
	require.Len(t, raw, 64)
	r, s := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	require.True(t, ecdsa.Verify(&key.PublicKey, digest[:], r, s))
}

// TestECDSASignatureToP1363_MalformedDERRefused feeds the conversion
// backend replies that parse as DER but cannot be a signature for the curve:
// each is refused with ErrMalformedECDSASignature, never a panic.
func TestECDSASignatureToP1363_MalformedDERRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n := elliptic.P256().Params().N
	one := big.NewInt(1)
	wide := new(big.Int).Lsh(one, 600)

	cases := map[string][]byte{
		"r wider than the curve": derSig(t, wide, one),
		"s wider than the curve": derSig(t, one, wide),
		"r equals the order":     derSig(t, n, one),
		"s equals the order":     derSig(t, one, n),
		"r zero":                 derSig(t, big.NewInt(0), one),
		"s negative":             derSig(t, one, big.NewInt(-5)),
		"trailing data":          append(derSig(t, one, one), 0x00, 0x01),
	}
	for name, sig := range cases {
		t.Run(name, func(t *testing.T) {
			require.NotPanics(t, func() {
				_, err = ECDSASignatureToP1363(sig, key.Public())
			})
			require.ErrorIs(t, err, ErrMalformedECDSASignature)
		})
	}
}

func TestECDSASignatureToP1363_RawPassesThrough(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("raw"))
	var raw []byte
	for raw == nil || raw[0] == 0x30 { // a leading SEQUENCE tag could parse as DER
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		require.NoError(t, err)
		raw = make([]byte, 64)
		r.FillBytes(raw[:32])
		s.FillBytes(raw[32:])
	}
	out, err := ECDSASignatureToP1363(raw, key.Public())
	require.NoError(t, err)
	require.Equal(t, raw, out)
	require.True(t, ecdsa.Verify(&key.PublicKey, digest[:],
		new(big.Int).SetBytes(out[:32]), new(big.Int).SetBytes(out[32:])))
}

// TestECDSASignatureToP1363_RawScalarOutOfRange pins that a raw r||s reply is
// held to the range a DER one is: a zero half, or one at or above the curve
// order, is refused rather than published as a signature no verifier accepts
// (#3375).
func TestECDSASignatureToP1363_RawScalarOutOfRange(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	n := elliptic.P256().Params().N
	one := big.NewInt(1)
	for name, halves := range map[string][2]*big.Int{
		"zero s":    {one, big.NewInt(0)},
		"zero r":    {big.NewInt(0), one},
		"r is N":    {n, one},
		"s above N": {one, new(big.Int).Add(n, one)},
	} {
		t.Run(name, func(t *testing.T) {
			raw := make([]byte, 64)
			raw[0] = 0xff // not a DER SEQUENCE tag
			halves[0].FillBytes(raw[:32])
			halves[1].FillBytes(raw[32:])
			_, err := ECDSASignatureToP1363(raw, key.Public())
			require.ErrorIs(t, err, ErrMalformedECDSASignature)
		})
	}
}
