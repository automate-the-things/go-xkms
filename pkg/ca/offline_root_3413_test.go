package ca

import (
	"context"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Review findings of #3339 (go-xkms#3413) on the offline root.

// A revocation (certs:revoke) on a partially imported hierarchy never
// provisions the missing descendant (#3413).
func TestOfflineRoot3413_RevokeNeverProvisions(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca := completePolicyHierarchy(t, f, true)

	err := ca.Revoke(ctx, big.NewInt(42), 0)
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "no descendant is stored by a revocation")
	assert.False(t, ca.IsInitialized())
}

// A CRL download is a waiting replica's first request after another node
// completes the import: it activates the replica (#3413).
func TestOfflineRoot3413_CRLActivatesAWaitingReplica(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	nodeA, requests := f.initWaiting(t)
	nodeB := f.newCA(t)
	require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)
	_, err := nodeB.CRL(ctx)
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)

	_, err = nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)

	crl, err := nodeB.CRL(ctx)
	require.NoError(t, err)
	assert.NotEmpty(t, crl)
	assert.True(t, nodeB.IsInitialized())
}
