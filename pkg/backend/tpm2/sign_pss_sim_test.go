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
	"crypto/rand"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A crypto.Signer caller asks for RSA-PSS per operation with rsa.PSSOptions;
// the TPM signer passes that request to the TPM, so a CoRIM signed as PS256
// with a TPM RSA key verifies as PS256.
func TestSigner_PSSOptions_SignsAVerifiablePS256CoRIM(t *testing.T) {
	backend := simSigningBackend(t)
	ctx := context.Background()

	attrs := &types.KeyAttributes{
		CN:            "pss-corim-rsa",
		KeyAlgorithm:  x509.RSA,
		KeyType:       types.KeyTypeSigning,
		StoreType:     types.StoreTPM2,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err := backend.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	signer, err := backend.Signer(ctx, attrs)
	require.NoError(t, err)

	coseSigner, err := cose.NewSigner(cose.AlgorithmPS256, signer)
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Payload = []byte("corim")
	require.NoError(t, msg.Sign(rand.Reader, nil, coseSigner))

	verifier, err := cose.NewVerifier(cose.AlgorithmPS256, signer.Public())
	require.NoError(t, err)
	require.NoError(t, msg.Verify(nil, verifier), "the TPM signature must be RSA-PSS")
}
