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

package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSignPublisherCSR_KMSKey: a key the tpm2 backend holds is certified
// under the publisher profile, on the backend's own statement of its store.
func TestSignPublisherCSR_KMSKey(t *testing.T) {
	tpm, cleanup := newSimulatorCABackend(t)
	defer cleanup()
	c := setupTestCA(t)
	c.keyStore = tpm
	ctx := context.Background()

	rsaAttrs := types.KeyAttributes{
		CN: "publisher-tpm2-rsa", TenantID: testTenant, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	generated := rsaAttrs
	_, err := tpm.GenerateRSA(ctx, &generated)
	require.NoError(t, err)
	ecAttrs := types.KeyAttributes{
		CN: "publisher-tpm2-ecdsa", TenantID: testTenant, StoreType: types.StoreTPM2, KeyType: types.KeyTypeSigning,
		KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	generated = ecAttrs
	_, err = tpm.GenerateECDSA(ctx, &generated)
	require.NoError(t, err)

	for _, attrs := range []types.KeyAttributes{rsaAttrs, ecAttrs} {
		t.Run(attrs.KeyAlgorithm.String(), func(t *testing.T) {
			opened := attrs
			signer, err := tpm.Signer(ctx, &opened)
			require.NoError(t, err)
			csr := codeSigningCSR(t, signer, &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}})

			boundKey := attrs
			opts := &SignOptions{TenantID: testTenant, BoundKey: &boundKey}
			cert, err := c.SignPublisherCSR(ctx, csr, opts)
			require.NoError(t, err)

			assert.Equal(t, mustMarshalPub(t, signer.Public()), cert.RawSubjectPublicKeyInfo)
			assert.Equal(t, publisherName, cert.Subject.CommonName)
			assert.Equal(t, []string{publisherName}, cert.DNSNames)
			requireTenant(t, cert, testTenant)
			assert.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
			assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
			assert.False(t, cert.IsCA)
			assert.Equal(t, codeSigningDefaultLifetime, cert.NotAfter.Sub(cert.NotBefore))

			assert.Equal(t, attrs, boundKey, "the caller's key attributes are not changed")
			assert.Nil(t, opts.resolvedProfile, "the caller's options are not changed")
		})
	}
}
