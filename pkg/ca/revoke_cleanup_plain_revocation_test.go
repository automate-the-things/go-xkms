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

// TestRevokeCert_PlainRevocationStaysWithoutCleanup: a certificate revoked
// without DeleteKeys stays a completed revocation. A later DeleteKeys call
// is refused with ErrAlreadyRevoked and deletes nothing, even when a
// duplicate DeleteKeys call left a pending cleanup entry in the store
// before it stopped: only the revocation's own record can say its cleanup
// is pending.
func TestRevokeCert_PlainRevocationStaysWithoutCleanup(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "plain-revocation.example.com"
	cert := issueWithKeyAttrs(t, ca, cn, sharedKeyAttrs(cn))

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonSuperseded}))
	// What a DeleteKeys call that stopped after its first write leaves.
	require.NoError(t, ca.revocationStore.Put(ctx,
		"revocation-cleanup/"+cert.SerialNumber.Text(10)+".json",
		[]byte(`{"serial":"`+cert.SerialNumber.Text(10)+`"}`)))

	err := ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true})
	require.ErrorIs(t, err, ErrAlreadyRevoked)

	_, err = ca.keyStore.Signer(ctx, sharedKeyAttrs(cn))
	require.NoError(t, err, "the key is kept")
	_, err = ca.certStore.GetCertificate(cn)
	require.NoError(t, err, "the certificate is kept")
}
