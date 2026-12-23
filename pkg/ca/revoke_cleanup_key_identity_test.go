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
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestRevokeCert_DeletesKeyBesideAnotherKeyWithItsCN: two keys share a
// common name but differ in algorithm and partition, so they are two keys.
// Revoking the certificate of one with DeleteKeys deletes that key; the
// other key's unrevoked certificate does not keep it.
func TestRevokeCert_DeletesKeyBesideAnotherKeyWithItsCN(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const keyCN = "same-cn-two-keys.example.com"

	ecAttrs := sharedKeyAttrs(keyCN)
	rsaAttrs := func() *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            keyCN,
			Partition:     "other",
			StoreType:     types.StoreSoftware,
			KeyType:       types.KeyTypeTLS,
			KeyAlgorithm:  x509.RSA,
			RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		}
	}
	certA := issueWithKeyAttrs(t, ca, "same-cn-a.example.com", ecAttrs)
	certB := issueWithKeyAttrs(t, ca, "same-cn-b.example.com", rsaAttrs())
	require.False(t, samePublicKey(certA.PublicKey, certB.PublicKey), "the subjects use two keys")

	require.NoError(t, ca.RevokeCert(ctx, certA, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true}))

	_, err := ca.keyStore.Signer(ctx, sharedKeyAttrs(keyCN))
	require.Error(t, err, "the revoked certificate's key is deleted")
	requireReplacementIntact(t, ca, certB, rsaAttrs())
}
