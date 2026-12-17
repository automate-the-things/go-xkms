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

package ca

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// TestRevokeCert_UnassignedReasonWritesNothing pins that a reason RFC 5280
// §5.3.1 does not assign (7) is refused before the revocation is written,
// so a corrected retry can still revoke.
func TestRevokeCert_UnassignedReasonWritesNothing(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	cert, _ := issueServerKeyedCert(t, ca, "unassigned-reason.example.com")

	for _, reason := range []int{7, -1, 11} {
		err := ca.RevokeCert(ctx, cert, RevokeOptions{Reason: reason, DeleteKeys: true})
		require.ErrorIs(t, err, ErrInvalidRequest, "reason %d", reason)
		revoked, err := ca.IsRevoked(cert.SerialNumber)
		require.NoError(t, err)
		require.False(t, revoked, "no revocation is recorded for reason %d", reason)
		record, err := ca.lookupRevocation(ctx, cert.SerialNumber)
		require.NoError(t, err)
		require.Nil(t, record, "no revocation record is stored for reason %d", reason)
		_, err = ca.certStore.GetCertificate(cert.Subject.CommonName)
		require.NoError(t, err, "the refused revocation deletes nothing")
	}

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise}))
	revoked, err := ca.IsRevoked(cert.SerialNumber)
	require.NoError(t, err)
	require.True(t, revoked, "a corrected retry revokes")
}

// TestRevokeCert_KeepsReplacementCertificate: certificate B, issued under
// the same CN after A was deleted from the store, must survive revoking A
// with DeleteKeys: the certificate and key are deleted only while the
// stored serial is A's.
func TestRevokeCert_KeepsReplacementCertificate(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "revoke-replacement.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, cn)

	// A leaves the store (an operator delete, or a cleanup that ran), and B
	// is issued under the same name and key attributes.
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	again := *attrs
	issued, err := ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant, Subject: Subject{CommonName: cn}, Valid: 30, KeyAttributes: &again,
	})
	require.NoError(t, err)
	certB := issued.Certificate
	require.NotZero(t, certB.SerialNumber.Cmp(certA.SerialNumber))

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	stored, err := ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "certificate B survives the revocation of A")
	require.Zero(t, stored.SerialNumber.Cmp(certB.SerialNumber))
	signer, err := ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the key certificate B names survives the revocation of A")
	require.True(t, sameRevokedPublicKey(signer.Public(), certB.PublicKey))
	digest := sha256.Sum256([]byte("still signs"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "certificate B's key can still sign")
	revoked, err := ca.IsRevoked(certB.SerialNumber)
	require.NoError(t, err)
	require.False(t, revoked)
}

// TestRevokeCert_KeepsReplacementKey: when the revoked certificate's key
// was deleted and a new key generated since under the same attributes, the
// cleanup keeps the new key: it deletes a key only while it is still the
// revoked certificate's.
func TestRevokeCert_KeepsReplacementKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "revoke-replacement-key.example.com"
	certA, attrs := issueServerKeyedCert(t, ca, cn)

	// Key A and certificate A are removed out of band, and a new key is
	// generated under the same attributes, not yet certified.
	require.NoError(t, ca.keyStore.DeleteKey(ctx, attrs))
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	again := *attrs
	replacement, err := ca.getOrGenerateKey(ctx, &CertificateRequest{
		TenantID: testTenant, Subject: Subject{CommonName: cn}, KeyAttributes: &again,
	})
	require.NoError(t, err)
	require.False(t, sameRevokedPublicKey(replacement.Public(), certA.PublicKey))

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	signer, err := ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "the replacement key survives the revocation of A")
	require.True(t, sameRevokedPublicKey(signer.Public(), replacement.Public()))
	attrsA, err := ca.resolveIssuedKeyAttributes(ctx, certA.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, attrsA, "the revocation removes A's stale issued-key record")
	_, err = ca.certStore.GetCertificate(cn)
	require.ErrorIs(t, err, certstore.ErrCertNotFound)
}
