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

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestSignCSR_BoundKeyKeepsKeyAfterRevocation: a certificate SignCSR issues
// for a bound keystore key is a user of that key, so revoking the older
// certificate the key was generated for with DeleteKeys keeps the key.
func TestSignCSR_BoundKeyKeepsKeyAfterRevocation(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "bound-key-owner.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, keyCN)

	signer, err := ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "bound-key-user.example.com"},
		DNSNames: []string{"bound-key-user.example.com"},
	}, signer)
	require.NoError(t, err)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})

	certB, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err)

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	requireReplacementIntact(t, ca, certB, attrs)
}
