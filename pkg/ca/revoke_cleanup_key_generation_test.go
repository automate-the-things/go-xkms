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

// TestRevokeCert_OlderKeyGenerationIsNoUser: a certificate issued before the
// key was rotated certifies the old generation, not the key now stored under
// the same attributes. It does not keep that key from the cleanup of the
// only certificate issued for it.
func TestRevokeCert_OlderKeyGenerationIsNoUser(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "key-generation.example.com"
	certOld := issueWithKeyAttrs(t, ca, "generation-old.example.com", sharedKeyAttrs(keyCN))
	_, err := ca.keyStore.RotateKey(ctx, sharedKeyAttrs(keyCN))
	require.NoError(t, err)
	certNew := issueWithKeyAttrs(t, ca, "generation-new.example.com", sharedKeyAttrs(keyCN))
	require.False(t, samePublicKey(certOld.PublicKey, certNew.PublicKey), "the certificates certify different generations")

	require.NoError(t, ca.RevokeCert(ctx, certNew, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	_, err = ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.Error(t, err, "the new generation, which no unrevoked certificate certifies, is deleted")
}
