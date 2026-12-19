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

// TestRevokeCert_ReplacementWithOtherKeyKeepsOldKey: while a newer
// certificate holds the revoked certificate's name, the cleanup deletes no
// key, even when the replacement certifies a different key and the revoked
// certificate's key is still stored.
func TestRevokeCert_ReplacementWithOtherKeyKeepsOldKey(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "replacement-other-key.example.com"
	certA := issueWithKeyAttrs(t, ca, cn, sharedKeyAttrs("replacement-old-key.example.com"))
	require.NoError(t, ca.certStore.DeleteCertificate(cn))
	certB := issueWithKeyAttrs(t, ca, cn, sharedKeyAttrs("replacement-new-key.example.com"))
	require.False(t, samePublicKey(certA.PublicKey, certB.PublicKey), "the replacement certifies another key")

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err := ca.keyStore.Signer(ctx, sharedKeyAttrs("replacement-old-key.example.com"))
	require.NoError(t, err, "the revoked certificate's key is kept while a newer certificate holds the name")
	requireReplacementIntact(t, ca, certB, sharedKeyAttrs("replacement-new-key.example.com"))
}
