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

// TestRevokeCert_ReplacementWithOtherKeyDeletesOldKey: a certificate
// reissued under the same name with a new key is no user of the old key, so
// revoking the old certificate with DeleteKeys deletes the old key and its
// record, and leaves the replacement and its key intact.
func TestRevokeCert_ReplacementWithOtherKeyDeletesOldKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "replacement-other-key.example.com"
	certA := issueWithKeyAttrs(t, ca, cn, sharedKeyAttrs("replacement-old-key.example.com"))
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	certB := issueWithKeyAttrs(t, ca, cn, sharedKeyAttrs("replacement-new-key.example.com"))
	require.False(t, samePublicKey(certA.PublicKey, certB.PublicKey), "the replacement certifies another key")

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	_, err := ca.keyStore.Signer(ctx, sharedKeyAttrs("replacement-old-key.example.com"))
	require.Error(t, err, "the revoked certificate's key is deleted when no live certificate uses it")
	rec, err := ca.readIssuedKeyRecord(ctx, certA.SerialNumber)
	require.NoError(t, err)
	require.Nil(t, rec, "the revoked certificate's record is removed")
	requireReplacementIntact(t, ca, certB, sharedKeyAttrs("replacement-new-key.example.com"))
}
