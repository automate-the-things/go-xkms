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
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestRevokeCert_RetryFinishesUnfinishedCleanup: a revocation whose cleanup
// stopped on a certificate store fault is recorded; a retry with DeleteKeys
// finishes the cleanup instead of reporting ErrAlreadyRevoked, and leaves
// the recorded reason and time as they were.
func TestRevokeCert_RetryFinishesUnfinishedCleanup(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	const cn = "cleanup-retry.example.com"
	cert, attrs := issueServerKeyedCert(t, ca, cn)

	store := &cleanupCertStore{CertStore: ca.certStore}
	ca.certStore = store
	store.failGet.Store(true)
	require.Error(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}))

	recorded, err := ca.lookupRevocation(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.NotNil(t, recorded, "the revocation is recorded before the cleanup")

	store.failGet.Store(false)
	// A retry that names another reason is refused with the recorded one,
	// and leaves the cleanup pending.
	err = ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	require.True(t, errors.Is(err, ErrAlreadyRevoked), "a conflicting reason is refused: %v", err)
	require.Contains(t, err.Error(), fmt.Sprintf("reason %d", ReasonKeyCompromise), "the refusal names the recorded reason")
	_, err = ca.keyStore.Signer(ctx, attrs)
	require.NoError(t, err, "a refused retry deletes nothing")

	require.NoError(t, ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonKeyCompromise, DeleteKeys: true}),
		"a retry finishes the cleanup")

	_, err = store.GetCertificate(cn)
	require.Error(t, err, "the revoked certificate is deleted")
	_, err = ca.keyStore.Signer(ctx, attrs)
	require.Error(t, err, "the revoked certificate's key is deleted")

	after, err := ca.lookupRevocation(ctx, cert.SerialNumber)
	require.NoError(t, err)
	require.Equal(t, recorded.Reason, after.Reason, "the retry keeps the recorded reason")
	require.True(t, recorded.RevocationTime.Equal(after.RevocationTime), "the retry keeps the recorded time")

	err = ca.RevokeCert(ctx, cert, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	require.True(t, errors.Is(err, ErrAlreadyRevoked), "a finished cleanup is not run again: %v", err)

	// A certificate revoked without DeleteKeys has no cleanup pending: a
	// later revocation with DeleteKeys is refused and deletes nothing.
	const plainCN = "plain-then-delete.example.com"
	plain, plainAttrs := issueServerKeyedCert(t, ca, plainCN)
	require.NoError(t, ca.RevokeCert(ctx, plain, RevokeOptions{Reason: ReasonSuperseded}))
	err = ca.RevokeCert(ctx, plain, RevokeOptions{Reason: ReasonSuperseded, DeleteKeys: true})
	require.True(t, errors.Is(err, ErrAlreadyRevoked), "%v", err)
	_, err = ca.keyStore.Signer(ctx, plainAttrs)
	require.NoError(t, err, "the plainly revoked certificate's key stays")
}
