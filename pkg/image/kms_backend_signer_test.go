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

package image

import (
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_SignsWithATPMBackendKey proves the crypto.Signer the TPM
// backend returns is a KMSSigner naming the TPM store, so it is used as it
// is, with no wrapper: it requests a code-signing certificate, signs an
// image, and the attestation verifies against that certificate.
func TestSigner_SignsWithATPMBackendKey(t *testing.T) {
	b, err := tpm2backend.NewBackend(&tpm2backend.Config{
		UseSimulator: true,
		Keys:         tpmblobtest.New(t),
		CN:           "image-signing-test",
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, b.Close()) })

	attrs := &types.KeyAttributes{
		CN:            "image-signer",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       types.KeyTypeSigning,
		Hash:          crypto.SHA256,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = b.GenerateKey(t.Context(), attrs)
	require.NoError(t, err)
	key, err := b.Signer(t.Context(), attrs)
	require.NoError(t, err)

	held, ok := key.(KMSSigner)
	require.True(t, ok, "%T names the store that holds its key", key)
	assert.Equal(t, types.StoreTPM2, held.KMSKey().Store())

	f := newSignerFixture(t, registryConfig{referrers: true})
	certificate, err := RequestCodeSigningCertificate(t.Context(), &testIssuer{t: t, pki: f.pki}, key, "tenant-a", "release signer")
	require.NoError(t, err, "a TPM key requests a code-signing certificate")

	signer, err := NewSigner(&SignerConfig{
		Signer:      key,
		Certificate: certificate,
		Chain:       []*x509.Certificate{f.pki.certificate},
		Registry:    f.client,
		Log:         &tlogRecorder{},
	})
	require.NoError(t, err, "a TPM key signs images")
	result, err := signer.SignImage(t.Context(), f.ref, nil)
	require.NoError(t, err)

	verified, err := f.verifier(t, VerifierConfig[purpose]{}).VerifyImage(t.Context(), f.ref)
	require.NoError(t, err)
	assert.Equal(t, result.Digest, verified.Digest)
	assert.True(t, key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(verified.Certificate.PublicKey))
}
