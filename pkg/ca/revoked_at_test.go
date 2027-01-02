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
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCA_RevokedAt: the time Revoke recorded on one node is the time every
// node reports, read from the replicated store.
func TestCA_RevokedAt(t *testing.T) {
	ctx := context.Background()
	nodeA := setupTestCA(t)
	nodeB := newClusterPeer(t, nodeA)
	cert := issueTestCert(t, nodeA, "revoked-at.example.com")
	other := issueTestCert(t, nodeA, "not-revoked.example.com")

	revokedAt, revoked, err := nodeB.RevokedAt(ctx, cert)
	require.NoError(t, err)
	assert.False(t, revoked)
	assert.True(t, revokedAt.IsZero())

	before := time.Now()
	require.NoError(t, nodeA.Revoke(ctx, cert.SerialNumber, ReasonKeyCompromise))
	after := time.Now()

	onB, revoked, err := nodeB.RevokedAt(ctx, cert)
	require.NoError(t, err)
	require.True(t, revoked, "B must see the revocation recorded on A")
	assert.False(t, onB.Before(before), "%s is before the revocation", onB)
	assert.False(t, onB.After(after), "%s is after the revocation", onB)

	onA, revoked, err := nodeA.RevokedAt(ctx, cert)
	require.NoError(t, err)
	require.True(t, revoked)
	assert.True(t, onA.Equal(onB), "A recorded %s, B reports %s", onA, onB)

	_, revoked, err = nodeB.RevokedAt(ctx, other)
	require.NoError(t, err)
	assert.False(t, revoked, "another certificate is not revoked")
}

// TestCA_RevokedAt_StoreFaultIsAnError: a revocation that cannot be read is
// an error, never "not revoked".
func TestCA_RevokedAt_StoreFaultIsAnError(t *testing.T) {
	ctx := context.Background()
	node := setupTestCA(t)
	cert := issueTestCert(t, node, "fault.example.com")
	require.NoError(t, node.RevokeCert(ctx, cert, RevokeOptions{}))

	faulty := &revocationFaultStore{Backend: node.revocationStore}
	peer := newUnloadedPeer(node, faulty)
	peer.initialized.Store(true)
	faulty.failGet = failKeysWithPrefix(revocationKeyPrefix)

	revokedAt, revoked, err := peer.RevokedAt(ctx, cert)
	require.ErrorIs(t, err, ErrStorageError)
	require.ErrorIs(t, err, errRevocationFault)
	assert.False(t, revoked)
	assert.True(t, revokedAt.IsZero())

	faulty.failGet = nil
	_, revoked, err = peer.RevokedAt(ctx, cert)
	require.NoError(t, err)
	assert.True(t, revoked, "a fault is not remembered as an answer")

	corrupt := newUnloadedPeer(node, node.revocationStore)
	corrupt.initialized.Store(true)
	require.NoError(t, node.revocationStore.Put(ctx, revocationKey(cert.SerialNumber)+".json", []byte("not-json")))
	_, revoked, err = corrupt.RevokedAt(ctx, cert)
	require.ErrorIs(t, err, ErrRevocationRecordCorrupt)
	assert.False(t, revoked)
}

func TestCA_RevokedAt_Refused(t *testing.T) {
	ctx := context.Background()
	node := setupTestCA(t)
	for name, cert := range map[string]*x509.Certificate{"no certificate": nil, "no serial": {}} {
		t.Run(name, func(t *testing.T) {
			_, revoked, err := node.RevokedAt(ctx, cert)
			require.ErrorIs(t, err, ErrInvalidCertificate)
			assert.False(t, revoked)
		})
	}

	_, revoked, err := setupUninitializedCA(t).RevokedAt(ctx, issueTestCert(t, node, "uninitialized.example.com"))
	require.ErrorIs(t, err, ErrNotInitialized)
	assert.False(t, revoked)
}
