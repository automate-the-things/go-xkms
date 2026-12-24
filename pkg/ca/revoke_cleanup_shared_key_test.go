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
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// sharedKeyAttrs returns key attributes naming one key by keyCN, independent
// of the certificate subject that uses it.
func sharedKeyAttrs(keyCN string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            keyCN,
		StoreType:     types.StoreSoftware,
		KeyType:       types.KeyTypeTLS,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
}

// TestRevokeCert_KeepsKeyAnotherSubjectUses: two subjects issued with the
// same explicit key attributes share one key. Revoking one of them with
// DeleteKeys keeps the key while the other, unrevoked certificate uses it.
func TestRevokeCert_KeepsKeyAnotherSubjectUses(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "shared-key.example.com"
	certA := issueWithKeyAttrs(t, ca, "subject-a.example.com", sharedKeyAttrs(keyCN))
	certB := issueWithKeyAttrs(t, ca, "subject-b.example.com", sharedKeyAttrs(keyCN))
	require.True(t, samePublicKey(certA.PublicKey, certB.PublicKey), "both subjects use the one key")

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err := ca.certStore.GetCertificate(certA.Subject.CommonName)
	require.Error(t, err, "the revoked certificate is deleted")
	requireReplacementIntact(t, ca, certB, sharedKeyAttrs(keyCN))
}

// TestRevokeCert_DeletesSharedKeyWhenEveryUserIsRevoked: once every
// certificate that uses a shared key is revoked, the last DeleteKeys
// revocation deletes the key.
func TestRevokeCert_DeletesSharedKeyWhenEveryUserIsRevoked(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "shared-key-all-revoked.example.com"
	certA := issueWithKeyAttrs(t, ca, "all-revoked-a.example.com", sharedKeyAttrs(keyCN))
	certB := issueWithKeyAttrs(t, ca, "all-revoked-b.example.com", sharedKeyAttrs(keyCN))

	require.NoError(t, ca.RevokeCert(ctx, certB, RevokeOptions{Reason: ReasonSuperseded}))
	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err := ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.Error(t, err, "no unrevoked certificate uses the key, so it is deleted")
}
