package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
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

// An interrupted import left the certificate store holding a certificate
// other than the winning claim: activation adopts the claim's certificate,
// on a restarted node and on an acknowledged retry (#3413).
func TestOfflineRoot3413_ActivationAdoptsTheWinningClaim(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	nodeA, requests := f.initWaiting(t)
	_, err := nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	winner := pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil))
	loser := pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NotEqual(t, winner, loser)
	claimed, err := f.revocations.PutIfAbsent(ctx, offlineImportKey(offlineIssuingCN), winner)
	require.NoError(t, err)
	require.True(t, claimed)
	loserCert, err := x509.ParseCertificate(loser)
	require.NoError(t, err)
	require.NoError(t, f.stores.certs.StoreCertificate(loserCert), "the loser's write landed before a crash")

	nodeB := f.newCA(t)
	require.NoError(t, nodeB.Load(ctx))
	active, err := nodeB.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, winner, active.Raw, "the claim's certificate is activated")
	stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, winner, stored.Raw, "the store is reconciled with the claim")

	cn, err := nodeA.ImportIssuedCA(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: winner}))
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cn)
	active, err = nodeA.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, winner, active.Raw)
}

// A certificate whose claim another replica holds is never written
// (#3413): publication stores the claim's certificate only.
func TestOfflineRoot3413_PublicationIsConditionalOnTheClaim(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	winner := pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil))
	loser, err := x509.ParseCertificate(pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil)))
	require.NoError(t, err)
	claimed, err := f.revocations.PutIfAbsent(ctx, offlineImportKey(offlineIssuingCN), winner)
	require.NoError(t, err)
	require.True(t, claimed)
	var written [][]byte
	ca.certStore = &cnFailingCertStore{CertStore: ca.certStore, fail: func(c *x509.Certificate) bool {
		written = append(written, c.Raw)
		return false
	}}

	err = ca.publishOfflineClaim(ctx, offlineIssuingCN, loser)
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Equal(t, [][]byte{winner}, written, "only the claim's certificate is written")
}

// A running CA accepts through the import API a certificate the offline
// root renewed for an issuer's key, refreshes its active chain and expiry,
// and refuses one that does not outlast the active certificate (#3413).
func TestOfflineRoot3413_RunningCARenewsAnIssuer(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	first := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first }))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first }))
	require.ErrorIs(t, err, ErrIssuedCARefused, "a certificate that does not outlast the active one is no renewal")

	later := first.Add(48 * time.Hour)
	renewed := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = later })
	cn, err := ca.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cn)
	active, err := ca.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), active.Raw)
	assert.Equal(t, later.Unix(), ca.offlineChainNotAfter.Load())
	held, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), held, "the claim names the renewal")
	require.NoError(t, issueLeaf(ctx, ca, "svc.example.com"))

	cn, err = ca.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err, "a retry of the renewal is acknowledged")
	assert.Equal(t, offlineIssuingCN, cn)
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
	_, err = issueEKActivated(t, ca, ctx, &CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: "ek"}}, ekKey.Public())
	require.ErrorIs(t, err, ErrCertificateExpired)
	_, _, err = ca.IssuerForIdentity(ctx, offlineEKCN)
	require.ErrorIs(t, err, ErrCertificateExpired)

	_, _, err = ca.IssuerForIdentity(ctx, offlineIssuingCN)
	require.NoError(t, err)
	require.NoError(t, issueLeaf(ctx, ca, "svc.example.com"))
}
