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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto"
	"crypto/x509"
	"testing"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A TPM signer keeps the padding it was made with: a caller that changes its
// attributes from RS256 to PS256 afterwards still gets a token whose signature
// is the RS256 its header names.
func TestSigner_KeepsItsPaddingWhenTheAttributesChange(t *testing.T) {
	ctx := context.Background()
	backend := simSigningBackend(t)

	newAttrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:                 cn,
			KeyAlgorithm:       x509.RSA,
			KeyType:            types.KeyTypeSigning,
			StoreType:          types.StoreTPM2,
			Hash:               crypto.SHA256,
			SignatureAlgorithm: x509.SHA256WithRSA,
			RSAAttributes:      &types.RSAAttributes{KeySize: 2048},
		}
	}

	generateThenSigner := func(t *testing.T, attrs *types.KeyAttributes) crypto.Signer {
		_, err := backend.GenerateKey(ctx, attrs)
		require.NoError(t, err)
		signer, err := backend.Signer(ctx, attrs)
		require.NoError(t, err)
		return signer
	}

	for _, tc := range []struct {
		name   string
		handle tpm2.TPMHandle
		make   func(t *testing.T, attrs *types.KeyAttributes) crypto.Signer
	}{
		{"GenerateKey", 0, func(t *testing.T, attrs *types.KeyAttributes) crypto.Signer {
			key, err := backend.GenerateKey(ctx, attrs)
			require.NoError(t, err)
			signer, ok := key.(crypto.Signer)
			require.True(t, ok, "a TPM key is a crypto.Signer")
			return signer
		}},
		{"Signer", 0, generateThenSigner},
		{"Signer of a persistent handle", 0x81010020, generateThenSigner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := newAttrs("padding-" + tc.name)
			if tc.handle != 0 {
				attrs.KeyType = types.KeyTypeCA
				attrs.TPMAttributes = &types.TPMAttributes{PersistentHandle: tc.handle}
			}
			signer := tc.make(t, attrs)
			header := *attrs

			attrs.SignatureAlgorithm = x509.SHA256WithRSAPSS

			token, err := jwt.NewSigner().SignWithSigner(signer, gojwt.MapClaims{"sub": "user"}, &header)
			require.NoError(t, err)
			parsed, err := gojwt.Parse(token, func(*gojwt.Token) (interface{}, error) {
				return signer.Public(), nil
			}, gojwt.WithValidMethods([]string{"RS256"}))
			require.NoError(t, err, "the signature must be the RS256 the header names")
			require.True(t, parsed.Valid)
		})
	}
}
