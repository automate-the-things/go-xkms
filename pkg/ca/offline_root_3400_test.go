package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// Review findings of #3339 (go-xkms#3400) on the offline root.

const offlinePolicyCN = "Offline Policy CA"

// cnFailingCertStore refuses to store the certificates fail selects.
type cnFailingCertStore struct {
	certstore.CertStore
	fail func(*x509.Certificate) bool
	err  error // assert.AnError when nil
}

func (s *cnFailingCertStore) StoreCertificate(cert *x509.Certificate) error {
	if s.fail(cert) {
		if s.err != nil {
			return s.err
		}
		return assert.AnError
	}
	return s.CertStore.StoreCertificate(cert)
}

// newPolicyFixture puts a policy CA between the offline root and the
// issuing CA, so the issuing CA is a descendant the node provisions itself.
func newPolicyFixture(t *testing.T) *offlineRootFixture {
	t.Helper()
	f := newOfflineRootFixture(t)
	f.root = newEditedOfflineRoot(t, offlineRootCN, func(c *x509.Certificate) { c.MaxPathLen = 2 })
	f.config = offlineRootConfig(f.root.file)
	f.config.Identity[0].MaxPathLength = 2
	policy := f.config.Identity[1]
	policy.Subject.CommonName = offlinePolicyCN
	policy.MaxPathLength, policy.MaxPathLengthZero = 1, false
	identities := []Identity{f.config.Identity[0], policy}
	f.config.Identity = append(identities, f.config.Identity[1:]...)
	f.config.SelectedCA = 2
	require.NoError(t, f.config.Validate())
	return f
}

func signPolicy(t *testing.T, f *offlineRootFixture, requests map[string][]byte) []byte {
	t.Helper()
	return f.root.sign(t, requests[offlinePolicyCN], func(c *x509.Certificate) {
		c.MaxPathLen, c.MaxPathLenZero = 1, false
	})
}

func issueLeaf(ctx context.Context, ca *CA, cn string) error {
	_, err := ca.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: cn},
		SANS:     &SubjectAlternativeNames{DNS: []string{cn}},
		Valid:    30,
	})
	return err
}

// completePolicyHierarchy imports both children of the root on one node,
// the issuing CA's certificate store write failing when failIssuing is set.
func completePolicyHierarchy(t *testing.T, f *offlineRootFixture, failIssuing bool) *CA {
	t.Helper()
	return completePolicyHierarchyWith(t, f, failIssuing, func() {})
}

// completePolicyHierarchyWith runs waiting after the first node waits.
func completePolicyHierarchyWith(t *testing.T, f *offlineRootFixture, failIssuing bool, waiting func()) *CA {
	t.Helper()
	ctx := context.Background()
	ca, requests := f.initWaiting(t)
	waiting()
	if failIssuing {
		certs := ca.certStore
		ca.certStore = &cnFailingCertStore{CertStore: certs, fail: func(c *x509.Certificate) bool {
			return c.Subject.CommonName == offlineIssuingCN
		}}
		defer func() { ca.certStore = certs }()
	}
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, signPolicy(t, f, requests))
	if failIssuing {
		require.ErrorIs(t, err, assert.AnError)
		return ca
	}
	require.NoError(t, err)
	require.True(t, ca.IsInitialized())
	return ca
}

func TestOfflineRoot3400_ListingNeverProvisions(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	var nodeB *CA
	nodeA := completePolicyHierarchyWith(t, f, true, func() {
		nodeB = f.newCA(t)
		require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)
	})
	require.False(t, nodeA.IsInitialized())
	claim, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err, "the interrupted provisioning claimed its certificate")

	// A certs:read listing on the other node neither issues nor stores.
	listed, err := nodeB.OfflineSigningRequests(ctx)
	require.NoError(t, err)
	assert.Empty(t, listed)
	assert.Empty(t, awaitingIssued(t, nodeB))
	assert.False(t, nodeB.IsInitialized())
	_, err = f.stores.certs.GetCertificate(offlineIssuingCN)
	require.Error(t, err, "listing stored no certificate")
	held, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err)
	assert.Equal(t, claim, held)
}

func TestOfflineRoot3400_ReplicasStoreTheWinningDescendant(t *testing.T) {
	ctx := context.Background()
	f := newPolicyFixture(t)
	completePolicyHierarchy(t, f, true)
	claim, err := f.revocations.Get(ctx, offlineImportKey(offlineIssuingCN))
	require.NoError(t, err)

	// The other replica issues its own certificate, loses the claim and
	// stores and serves the winning one.
	nodeB := f.newCA(t)
	require.NoError(t, nodeB.Load(ctx))
	require.True(t, nodeB.IsInitialized())
	stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
	require.NoError(t, err)
	assert.Equal(t, claim, stored.Raw)
	served, err := nodeB.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, claim, served.Raw)
	require.NoError(t, issueLeaf(ctx, nodeB, "leaf.example.com"))
}

func TestOfflineRoot3400_StoredDescendantIsValidated(t *testing.T) {
	ctx := context.Background()
	for name, edit := range map[string]func(t *testing.T, f *offlineRootFixture, stored *x509.Certificate) *x509.Certificate{
		"another key": func(t *testing.T, f *offlineRootFixture, stored *x509.Certificate) *x509.Certificate {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			policy, err := f.stores.certs.GetCertificate(offlinePolicyCN)
			require.NoError(t, err)
			// The issuer name is right, the signature cannot be: the key
			// check comes first.
			template := *stored
			template.SerialNumber = big.NewInt(time.Now().UnixNano())
			parent := *policy
			parent.PublicKey = key.Public()
			der, err := x509.CreateCertificate(rand.Reader, &template, &parent, key.Public(), key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			return cert
		},
		"another parent": func(t *testing.T, f *offlineRootFixture, stored *x509.Certificate) *x509.Certificate {
			template := *stored
			template.SerialNumber = big.NewInt(time.Now().UnixNano())
			der, err := x509.CreateCertificate(rand.Reader, &template, f.root.cert, stored.PublicKey, f.root.key)
			require.NoError(t, err)
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			return cert
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPolicyFixture(t)
			completePolicyHierarchy(t, f, false)
			stored, err := f.stores.certs.GetCertificate(offlineIssuingCN)
			require.NoError(t, err)
			require.NoError(t, f.stores.certs.StoreCertificate(edit(t, f, stored)))

			restarted := f.newCA(t)
			require.ErrorIs(t, restarted.Load(ctx), ErrCAIncomplete)
			assert.False(t, restarted.IsInitialized())
		})
	}
}

func TestOfflineRoot3400_WaitingReplicaIssuesAfterImport(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	nodeA, requests := f.initWaiting(t)
	nodeB := f.newCA(t)
	require.ErrorIs(t, nodeB.Load(ctx), ErrAwaitingIssuedCA)
	require.ErrorIs(t, issueLeaf(ctx, nodeB, "early.example.com"), ErrAwaitingIssuedCA)

	_, err := nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	_, err = nodeA.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)

	// Node B issues at once: nobody calls the import endpoints on it.
	require.NoError(t, issueLeaf(ctx, nodeB, "leaf.example.com"))
	assert.True(t, nodeB.IsInitialized())
}

func TestOfflineRoot3400_RetryWhileASiblingWaits(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	issued := f.root.sign(t, requests[offlineIssuingCN], nil)
	_, err := ca.ImportIssuedCA(ctx, issued)
	require.NoError(t, err)

	cn, err := ca.ImportIssuedCA(ctx, issued)
	require.NoError(t, err, "the response of the first import was lost")
	assert.Equal(t, offlineIssuingCN, cn)
	assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, ca))
}

func TestOfflineRoot3400_UnstoredClaimIsRecoverable(t *testing.T) {
	ctx := context.Background()

	t.Run("a held certificate that can no longer be stored is replaced", func(t *testing.T) {
		f := newOfflineRootFixture(t)
		ca, requests := f.initWaiting(t)
		first := f.root.sign(t, requests[offlineIssuingCN], nil)
		block, _ := pem.Decode(first)
		require.NotNil(t, block)

		certs := ca.certStore
		// The store refuses the first certificate (as it does a revoked
		// one) on every attempt.
		ca.certStore = &cnFailingCertStore{CertStore: certs, fail: func(c *x509.Certificate) bool {
			return string(c.Raw) == string(block.Bytes)
		}, err: certstore.ErrCertRevoked}
		_, err := ca.ImportIssuedCA(ctx, first)
		require.ErrorIs(t, err, certstore.ErrCertRevoked)

		corrected := f.root.sign(t, requests[offlineIssuingCN], nil)
		cn, err := ca.ImportIssuedCA(ctx, corrected)
		require.NoError(t, err)
		assert.Equal(t, offlineIssuingCN, cn)
		stored, err := certs.GetCertificate(offlineIssuingCN)
		require.NoError(t, err)
		correctedBlock, _ := pem.Decode(corrected)
		assert.Equal(t, correctedBlock.Bytes, stored.Raw)
		assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, ca))
	})

	t.Run("a held certificate still acceptable completes its import", func(t *testing.T) {
		f := newOfflineRootFixture(t)
		ca, requests := f.initWaiting(t)
		first := f.root.sign(t, requests[offlineIssuingCN], nil)
		block, _ := pem.Decode(first)

		certs := ca.certStore
		ca.certStore = &failingCertStore{CertStore: certs, failStore: assert.AnError}
		_, err := ca.ImportIssuedCA(ctx, first)
		require.ErrorIs(t, err, assert.AnError)
		ca.certStore = certs

		_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
		require.ErrorIs(t, err, ErrIssuedCARefused)
		stored, err := certs.GetCertificate(offlineIssuingCN)
		require.NoError(t, err)
		assert.Equal(t, block.Bytes, stored.Raw)
		assert.Equal(t, []string{offlineEKCN}, awaitingIssued(t, ca))
	})
}

func TestOfflineRoot3400_GeneralIssuerRefusesEndorsementUsage(t *testing.T) {
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(context.Background(), f.root.sign(t, requests[offlineIssuingCN], func(c *x509.Certificate) {
		c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{OIDTCGKpEKCertificate}
	}))
	require.ErrorIs(t, err, ErrIssuedCARefused)
	assert.ElementsMatch(t, []string{offlineIssuingCN, offlineEKCN}, awaitingIssued(t, ca))
}

func TestOfflineRoot3400_LoadAdoptsARenewedRoot(t *testing.T) {
	ctx := context.Background()
	f := newOfflineRootFixture(t)
	ca, requests := f.initWaiting(t)
	_, err := ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineIssuingCN], nil))
	require.NoError(t, err)
	_, err = ca.ImportIssuedCA(ctx, f.root.sign(t, requests[offlineEKCN], nil))
	require.NoError(t, err)

	// The operator renews the root with the same key and subject.
	template := *f.root.cert
	template.SerialNumber = big.NewInt(2)
	template.NotAfter = time.Now().AddDate(20, 0, 0)
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, f.root.key.Public(), f.root.key)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.root.file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))

	restarted := f.newCA(t)
	require.NoError(t, restarted.Load(ctx))
	assert.Equal(t, der, restarted.rootCert.Raw, "the validated file certificate is served")
	stored, err := f.stores.certs.GetCertificate(offlineRootCN)
	require.NoError(t, err)
	assert.Equal(t, der, stored.Raw, "the renewal is stored")
	require.NoError(t, issueLeaf(ctx, restarted, "leaf.example.com"))
}
