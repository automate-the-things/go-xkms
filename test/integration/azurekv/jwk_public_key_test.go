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

//go:build integration && azurekv

package integration

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJWKPublicKey checks that the emulator client turns the JSON Web Key
// Key Vault returns into the same public key that produced it, so
// currentPublicKey comparisons on the emulator path compare real keys.
func TestJWKPublicKey(t *testing.T) {
	t.Run("RSA", func(t *testing.T) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		kty := azkeys.KeyTypeRSA
		got, err := jwkPublicKey(&azkeys.JSONWebKey{
			Kty: &kty,
			N:   priv.N.Bytes(),
			E:   big.NewInt(int64(priv.E)).Bytes(),
		})
		require.NoError(t, err)
		assert.True(t, priv.PublicKey.Equal(got))
	})

	for _, tc := range []struct {
		crv   azkeys.CurveName
		curve elliptic.Curve
	}{
		{azkeys.CurveNameP256, elliptic.P256()},
		{azkeys.CurveNameP384, elliptic.P384()},
		{azkeys.CurveNameP521, elliptic.P521()},
	} {
		t.Run(string(tc.crv), func(t *testing.T) {
			priv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)
			point, err := priv.PublicKey.Bytes()
			require.NoError(t, err)
			size := (tc.curve.Params().BitSize + 7) / 8
			// Key Vault may drop leading zero bytes of a coordinate.
			x := new(big.Int).SetBytes(point[1 : 1+size]).Bytes()
			y := new(big.Int).SetBytes(point[1+size:]).Bytes()
			kty, crv := azkeys.KeyTypeEC, tc.crv
			got, err := jwkPublicKey(&azkeys.JSONWebKey{Kty: &kty, Crv: &crv, X: x, Y: y})
			require.NoError(t, err)
			assert.True(t, priv.PublicKey.Equal(got))
		})
	}

	t.Run("PEM from GetPublicKey path is PKIX", func(t *testing.T) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		point, err := priv.PublicKey.Bytes()
		require.NoError(t, err)
		kty, crv := azkeys.KeyTypeEC, azkeys.CurveNameP256
		pub, err := jwkPublicKey(&azkeys.JSONWebKey{Kty: &kty, Crv: &crv, X: point[1:33], Y: point[33:]})
		require.NoError(t, err)
		der, err := x509.MarshalPKIXPublicKey(pub)
		require.NoError(t, err)
		block, _ := pem.Decode(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		require.NotNil(t, block)
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		require.NoError(t, err)
		assert.True(t, priv.PublicKey.Equal(parsed))
	})

	t.Run("refusals", func(t *testing.T) {
		rsaKty, ecKty, oct := azkeys.KeyTypeRSA, azkeys.KeyTypeEC, azkeys.KeyTypeOct
		bad := azkeys.CurveName("P-256K")
		p256 := azkeys.CurveNameP256
		for name, jwk := range map[string]*azkeys.JSONWebKey{
			"nil":             nil,
			"no kty":          {},
			"rsa no E":        {Kty: &rsaKty, N: []byte{1}},
			"rsa E too large": {Kty: &rsaKty, N: []byte{1}, E: make([]byte, 9)},
			"ec no crv":       {Kty: &ecKty, X: []byte{1}, Y: []byte{1}},
			"ec bad curve":    {Kty: &ecKty, Crv: &bad, X: []byte{1}, Y: []byte{1}},
			"ec off curve":    {Kty: &ecKty, Crv: &p256, X: []byte{1}, Y: []byte{2}},
			"ec x too long":   {Kty: &ecKty, Crv: &p256, X: make([]byte, 33), Y: []byte{1}},
			"oct":             {Kty: &oct},
		} {
			_, err := jwkPublicKey(jwk)
			assert.Error(t, err, name)
		}
	})
}
