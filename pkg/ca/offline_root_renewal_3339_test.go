package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/pem"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renewalFixture is a working CA under an offline root, with its issuer's
// certificate expiring at first, and the requests to renew it.
func renewalFixture(t *testing.T) (*offlineRootFixture, *CA, map[string][]byte, time.Time) {
	t.Helper()
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	first := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first }))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	return f, ca, requests, first
}

// A retry of a renewal whose certificate write failed completes the
// renewal: it is never acknowledged while the old certificate stays active.
func TestOfflineRoot3339_RenewalRetryAfterAFailedWrite(t *testing.T) {
	ctx := context.Background()
	f, ca, requests, first := renewalFixture(t)
	renewed := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first.Add(48 * time.Hour) })

	certs := ca.certStore
	ca.certStore = &failingCertStore{CertStore: certs, failStore: assert.AnError}
	_, err := ca.ImportIssuedCA(ctx, renewed)
	require.ErrorIs(t, err, assert.AnError)
	ca.certStore = certs

	cn, err := ca.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cn)
	stored, err := certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), stored.Raw, "the retry stores the renewal")
	active, err := ca.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), active.Raw, "the retry activates the renewal")
}

// An issuer whose certificate is stored without an import claim (adopted
// from cluster staging) is renewed like an imported one.
func TestOfflineRoot3339_RenewsAnIssuerWithoutAClaim(t *testing.T) {
	ctx := context.Background()
	f, ca, requests, first := renewalFixture(t)
	require.NoError(t, f.revocations.Delete(ctx, offlineImportKey(offlineIssuingCN)))

	renewed := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first.Add(48 * time.Hour) })
	_, err := ca.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)
	active, err := ca.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), active.Raw)
	held, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), held)
}

// A renewal that the stored descendants do not chain to is refused before
// anything is replaced.
func TestOfflineRoot3339_RenewalKeepsTheDescendantsChaining(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	first := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlinePolicyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 1, false
		c.NotAfter = first
	}))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	before, err := f.stores.certs.GetCertificate(offlinePolicyCN)
	require.NoError(t, err)

	renamed := f.root.sign(t, requests[offlinePolicyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 1, false
		c.NotAfter = first.Add(48 * time.Hour)
		c.Subject = pkix.Name{CommonName: offlinePolicyCN, Organization: []string{"Another"}}
	})
	_, err = ca.ImportIssuedCA(ctx, renamed)
	require.ErrorIs(t, err, ErrIssuedCARefused)
	stored, err := f.stores.certs.GetCertificate(offlinePolicyCN)
	require.NoError(t, err)
	assert.Equal(t, before.Raw, stored.Raw, "the active certificate is kept")
	held, err := f.revocations.Get(ctx, offlineImportKey(offlinePolicyCN))
	require.NoError(t, err)
	assert.Equal(t, before.Raw, held, "the claim is kept")

	restarted := f.newCA(t)
	require.NoError(t, restarted.Load(ctx))
	require.NoError(t, issueLeaf(ctx, restarted, "leaf.example.com"))
}

// A running replica adopts a renewal another node imported once its own
// copy of the chain has expired.
func TestOfflineRoot3339_ReplicaAdoptsARenewal(t *testing.T) {
	ctx := context.Background()
	f, nodeA, requests, first := renewalFixture(t)
	nodeB := f.newCA(t)
	require.NoError(t, nodeB.Load(ctx))
	require.True(t, nodeB.IsInitialized())

	later := first.Add(48 * time.Hour)
	renewed := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = later })
	_, err := nodeA.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)

	// Node B's chain reaches the old certificate's expiry.
	past := time.Now().Add(-time.Minute).Unix()
	nodeB.offlineChainNotAfter.Store(past)
	expired := map[string]int64{}
	for cn := range *nodeB.offlineIssuerNotAfter.Load() {
		expired[cn] = past
	}
	nodeB.offlineIssuerNotAfter.Store(&expired)

	require.NoError(t, issueLeaf(ctx, nodeB, "leaf.example.com"))
	active, err := nodeB.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, renewed), active.Raw)
	assert.Equal(t, later.Unix(), nodeB.offlineChainNotAfter.Load())
}


// A CSR signed by a named issuer is held to that issuer's own chain, never
// to the selected issuer's.
func TestOfflineRoot3339_NamedIssuerSigningChecksItsOwnChain(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca := completePolicyHierarchy(t, f, false)
	signer, issuer, err := ca.IssuerForIdentity(ctx, offlinePolicyCN)
	require.NoError(t, err)

	chains := *ca.offlineIssuerNotAfter.Load()
	expired := map[string]int64{}
	for cn, notAfter := range chains {
		expired[cn] = notAfter
	}
	expired[offlinePolicyCN] = time.Now().Add(-time.Second).Unix()
	ca.offlineIssuerNotAfter.Store(&expired)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "named.example.com"},
		DNSNames: []string{"named.example.com"},
	}, key)
	require.NoError(t, err)
	csr := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	_, err = ca.SignCSR(ctx, csr, &SignOptions{Signer: signer, IssuerCert: issuer, TenantID: testTenant})
	require.ErrorIs(t, err, ErrCertificateExpired)
}

// TPM credentials are refused once the issuer's offline chain expires.
func TestOfflineRoot3339_TPMIssuanceChecksTheChainExpiry(t *testing.T) {
	ctx := context.Background()
	_, ca, _, _ := renewalFixture(t)
	ca.offlineChainNotAfter.Store(time.Now().Add(-time.Second).Unix())

	akKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = ca.issueAKCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "tpm-ak", Organization: "Test Organization"},
	}, &akKey.PublicKey)
	require.ErrorIs(t, err, ErrCertificateExpired)
}


// A TLS certificate stored with the intermediate a same-key renewal
// replaced is served with the renewal.
func TestOfflineRoot3339_TLSPresentsTheRenewedIntermediate(t *testing.T) {
	ctx := context.Background()
	f, ca, requests, first := renewalFixture(t)
	issued, err := ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "tls.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"tls.example"}},
		Valid:    30,
	})
	require.NoError(t, err)
	stored := tls.Certificate{Certificate: [][]byte{issued.Certificate.Raw, ca.intermediateCert.Raw}}

	renewed := f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = first.Add(48 * time.Hour) })
	_, err = ca.ImportIssuedCA(ctx, renewed)
	require.NoError(t, err)

	served := ca.withIssuerChain(stored)
	require.Len(t, served.Certificate, 2)
	assert.Equal(t, pemDER(t, renewed), served.Certificate[1])

	// A chain whose second certificate is another CA's is kept.
	other := tls.Certificate{Certificate: [][]byte{issued.Certificate.Raw, f.root.cert.Raw}}
	assert.Equal(t, other.Certificate, ca.withIssuerChain(other).Certificate)
}
