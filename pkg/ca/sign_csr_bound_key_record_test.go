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

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSignCSR_BoundKeyKeepsKeyAfterRevocation: a certificate SignCSR issues
// for a bound keystore key is a user of that key, so revoking the older
// certificate the key was generated for with DeleteKeys keeps the key.
func TestSignCSR_BoundKeyKeepsKeyAfterRevocation(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "bound-key-owner.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, keyCN)

	csrPEM := boundKeyCSR(t, ca, attrs, "bound-key-user.example.com")

	certB, err := ca.SignCSR(ctx, csrPEM, &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err)

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	requireReplacementIntact(t, ca, certB, attrs)
}

// boundKeyCSR returns a CSR for cn signed with the keystore key attrs names.
func boundKeyCSR(t *testing.T, ca *CA, attrs *types.KeyAttributes, cn string) []byte {
	t.Helper()
	signer, err := ca.keyStore.Signer(context.Background(), attrs)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: []string{cn},
	}, signer)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// TestSignCSR_BoundKeyRevocationKeepsCallerKey: a bound CSR certifies a key
// the caller manages. Revoking that certificate with DeleteKeys, when it is
// the only certificate recorded for the key, revokes and deletes the
// certificate but keeps the key.
func TestSignCSR_BoundKeyRevocationKeepsCallerKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "caller-managed.example.com"
	attrs := sharedKeyAttrs(keyCN)
	_, err := ca.keyStore.GenerateECDSA(ctx, attrs)
	require.NoError(t, err)
	const cn = "caller-managed-user.example.com"

	cert, err := ca.SignCSR(ctx, boundKeyCSR(t, ca, attrs, cn), &SignOptions{TenantID: testTenant, BoundKey: attrs})
	require.NoError(t, err)

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonCessationOfOperation, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.NoError(t, err, "the caller-managed key is kept")
	_, err = ca.certStore.GetCertificate(cn)
	require.Error(t, err, "the certificate is deleted")
}
