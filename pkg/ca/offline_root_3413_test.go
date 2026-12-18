package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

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

// An offline root whose extended key usage excludes TLS authentication is
// refused before anything is stored; a TLS-capable one is accepted (#3413).
func TestOfflineRoot3413_RootMustAdmitTLSUsage(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	})
	f.config = offlineRootConfig(f.root.file)
	err := f.newCA(t).Init(ctx)
	require.ErrorIs(t, err, ErrOfflineRootCertificate)
	assert.ErrorContains(t, err, "extended key usage")
	_, err = f.stores.certs.GetCertificate(offlineRootCN)
	require.Error(t, err, "a refused root is never stored")

	g := newOfflineRootFixture(t)
	g.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	})
	g.config = offlineRootConfig(g.root.file)
	g.initWaiting(t)
}

// Each issuer is held to the expiry of its own chain (#3413): an expired
// TPM endorsement sibling refuses EK issuance and its named issuer, while
// the selected TLS issuer, valid longer, still issues.
func TestOfflineRoot3413_SiblingChainsExpireOnTheirOwn(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	ekNotAfter := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], func(c *x509.Certificate) { c.NotAfter = ekNotAfter }))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	chains := *ca.offlineIssuerNotAfter.Load()
	assert.Equal(t, ekNotAfter.Unix(), chains[offlineEKCN], "the endorsement chain's own expiry is tracked")
	assert.Greater(t, chains[offlineIssuingCN], ekNotAfter.Unix())

	// The endorsement sibling expires first.
	expired := map[string]int64{offlineEKCN: time.Now().Add(-time.Second).Unix(), offlineIssuingCN: chains[offlineIssuingCN]}
	ca.offlineIssuerNotAfter.Store(&expired)
	ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = ca.IssueEKCertificate(ctx, &CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}}, ekKey.Public())
	require.ErrorIs(t, err, ErrCertificateExpired)
	_, _, err = ca.IssuerForIdentity(ctx, offlineEKCN)
	require.ErrorIs(t, err, ErrCertificateExpired)

	_, _, err = ca.IssuerForIdentity(ctx, offlineIssuingCN)
	require.NoError(t, err)
	require.NoError(t, issueLeaf(ctx, ca, "svc.example.com"))
}
