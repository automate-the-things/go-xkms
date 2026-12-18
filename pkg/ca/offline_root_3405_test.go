package ca

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// Review findings of #3339 (go-xkms#3403, go-xkms#3405) on the offline root.

const offlineSubIssuingCN = "Offline Sub Issuing CA"

// A general issuer restricted to code signing is refused on import: the
// server and client certificates it would sign never verify (#3405).
func TestOfflineRoot3405_ImportRefusesNonTLSIssuerUsage(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)

	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Contains(t, err.Error(), "extended key usage")

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused, "an issuer without client authentication cannot sign client certificates")
}

// A general issuer whose extended key usage holds both TLS usages is
// accepted, and the leaves it issues verify for both against the root.
func TestOfflineRoot3405_TLSRestrictedIssuerChainVerifies(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())

	issued, err := ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "tls.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"tls.example"}},
		Valid:    30,
	})
	require.NoError(t, err)
	leaf := issued.Certificate
	roots := x509.NewCertPool()
	roots.AddCert(f.root.cert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(ca.intermediateCert)
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}})
		require.NoError(t, err, "usage %v", usage)
	}
}

// A CA provisioned below an imported child is held to its configured path
// length like the child (#3405): an issuing CA limited to 0 with a CA
// configured below it is neither stored nor made ready.
func TestOfflineRoot3405_DescendantPathLengthChecked(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) { c.MaxPathLen = 3 })
	f.config.Identity[0].CertificateFile = f.root.file
	f.config.Identity[0].MaxPathLength = 3
	f.config.Identity[1].MaxPathLength = 2
	issuing := f.config.Identity[2]
	require.Equal(t, offlineIssuingCN, issuing.Subject.CommonName)
	issuing.MaxPathLength, issuing.MaxPathLengthZero = 0, true
	sub := issuing
	sub.Subject.CommonName = offlineSubIssuingCN
	sub.ParentCA = offlineIssuingCN
	f.config.Identity[2] = issuing
	f.config.Identity = append(f.config.Identity, sub)
	f.config.SelectedCA = len(f.config.Identity) - 1

	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlinePolicyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 2, false
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.Contains(t, err.Error(), "shorter than")
	assert.False(t, ca.IsInitialized())
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "a descendant breaking its path length is never stored")
}


// claimSwappingCertStore runs swap once, just before its first store: the
// claim is replaced by another node while this one is between claiming and
// storing.
type claimSwappingCertStore struct {
	certstore.CertStore
	swap func()
}

func (s *claimSwappingCertStore) StoreCertificate(cert *x509.Certificate) error {
	if s.swap != nil {
		swap := s.swap
		s.swap = nil
		swap()
	}
	return s.CertStore.StoreCertificate(cert)
}

func pemDER(t *testing.T, data []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	return block.Bytes
}

// A transient store failure never lets another import replace the claim
// its owner may still be storing (#3403, #3405).
func TestOfflineRoot3405_TransientStoreErrorKeepsTheClaim(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	first := f.root.sign(t, requests[offlineIssuingCN], nil)
	certs := ca.certStore
	ca.certStore = &cnFailingCertStore{CertStore: certs, fail: func(c *x509.Certificate) bool {
		return c.Subject.CommonName == offlineIssuingCN
	}}
	_, err := ca.ImportIssuedCA(ctx, first)
	require.ErrorIs(t, err, assert.AnError)

	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.ErrorIs(t, err, assert.AnError, "the transient error is returned, not a claim swap")
	held, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err)
	assert.Equal(t, pemDER(t, first), held)
}

// A claim replaced while its owner stores the certificate is published over
// the owner's write, so the claim and the stored certificate agree
// (#3403, #3405).
func TestOfflineRoot3405_ReplacedClaimIsPublishedOverTheOwnersWrite(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	first := pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil))
	other := pemDER(t, f.root.sign(t, requests[offlineIssuingCN], nil))
	swapper, ok := f.revocations.(storage.CompareAndSwapper)
	require.True(t, ok)
	certs := ca.certStore
	ca.certStore = &claimSwappingCertStore{CertStore: certs, swap: func() {
		swapped, _, err := swapper.CompareAndSwap(ctx, offlineImportKey(offlineIssuingCN), first, other)
		require.NoError(t, err)
		require.True(t, swapped)
	}}

	_, err := ca.ImportIssuedCA(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: first}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	stored, err := certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, other, stored.Raw, "the claim's certificate is the stored one")
}

// A refresh that fails reports its own error, not a missing signature
// (#3403, #3405).
func TestOfflineRoot3405_RefreshErrorIsNotAwaiting(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca := completePolicyHierarchy(t, f, true)
	auditErr := errors.New("audit sink down")
	ca.auditLogger = &cnFailingAudit{failingAuditLoggerCA: failingAuditLoggerCA{Err: auditErr}, cn: offlineIssuingCN}

	err := issueLeaf(ctx, ca, "leaf.example")
	require.ErrorIs(t, err, auditErr)
	assert.NotErrorIs(t, err, ErrAwaitingIssuedCA)
}

// CRL generation (certs:read) on a partially imported hierarchy never
// provisions the missing descendant (#3405).
func TestOfflineRoot3405_CRLNeverProvisions(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca := completePolicyHierarchy(t, f, true)

	_, err := ca.GenerateCRL(ctx)
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "no descendant is stored by a CRL request")
	assert.False(t, ca.IsInitialized())
}

// A refused import stores nothing, not even a descendant an earlier import
// left unprovisioned (#3405).
func TestOfflineRoot3405_RefusedImportNeverProvisions(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	ca := completePolicyHierarchy(t, f, true)
	stranger := newOfflineRoot(t, "Stranger Root")

	for _, data := range [][]byte{
		[]byte("not a certificate"),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: stranger.cert.Raw}),
	} {
		_, err := ca.ImportIssuedCA(ctx, data)
		require.ErrorIs(t, err, ErrIssuedCARefused)
		_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
		require.Error(t, err, "a refused import stores no descendant")
		assert.False(t, ca.IsInitialized())
	}
}

// The cluster signer and a named issuer are ready on a waiting replica at
// their first request after another node completes the import
// (#3403, #3405).
func TestOfflineRoot3405_WaitingReplicaSignerAfterImport(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	nodeA, requests := f.initWaiting(t)
	nodeB := f.newCA(t)
	require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)
	_, err := nodeB.Signer(ctx)
	require.ErrorIs(t, err, ErrAwaitingIssuedCA)

	_, err = nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)

	signer, err := nodeB.Signer(ctx)
	require.NoError(t, err)
	assert.NotNil(t, signer)
	_, cert, err := nodeB.IssuerForIdentity(ctx, offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, offlineIssuingCN, cert.Subject.CommonName)
}

// The running node that imported an issuer refuses issuance once the
// earliest certificate of the active chain expires (#3405).
func TestOfflineRoot3405_RunningNodeRefusesAfterChainExpiry(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	notAfter := time.Now().Add(48 * time.Hour).Truncate(time.Second)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) { c.NotAfter = notAfter }))
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	assert.Equal(t, notAfter.Unix(), ca.offlineChainNotAfter.Load(), "the earliest expiry of the chain is tracked")

	// The clock passes the issuer's NotAfter on the still-running node.
	ca.offlineChainNotAfter.Store(time.Now().Add(-time.Second).Unix())
	require.ErrorIs(t, issueLeaf(ctx, ca, "late.example"), ErrCertificateExpired)
	_, err = ca.Signer(ctx)
	require.ErrorIs(t, err, ErrCertificateExpired)
}
