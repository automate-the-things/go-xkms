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
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRevokeCert_KeepsKeyRotatedBeforeReissuance: the key a certificate was
// issued with is rotated under the same attributes before any certificate
// for the new key exists. Revoking the old certificate with DeleteKeys keeps
// the rotated key: it is not the key the revoked certificate certifies. The
// revocation reports the kept key and leaves its record in place.
func TestRevokeCert_KeepsKeyRotatedBeforeReissuance(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "rotated-before-reissue.example.com"

	cert := issueWithKeyAttrs(t, ca, keyCN, sharedKeyAttrs(keyCN))
	_, err := ca.keyStore.RotateKey(ctx, sharedKeyAttrs(keyCN))
	require.NoError(t, err)
	rotated, err := ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.NoError(t, err)
	require.False(t, samePublicKey(rotated.Public(), cert.PublicKey), "rotation replaced the key")

	err = ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
	require.ErrorIs(t, err, ErrKeyCertMismatch, "a key not shown to be the certificate's is reported kept")
	rec, err := ca.readIssuedKeyRecord(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, rec, "the record of the kept key stays")

	kept, err := ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.NoError(t, err, "the rotated key is kept")
	require.True(t, samePublicKey(kept.Public(), rotated.Public()), "the kept key is the rotated one")
}
