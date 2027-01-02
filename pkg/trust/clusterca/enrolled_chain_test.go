// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package clusterca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	acmeclient "github.com/jeremyhahn/go-xkms/pkg/acme/client"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// siblingIssuerCA returns a CA of clusterCAConfig, whose cluster intermediate
// is a sibling of the default issuer, with its anchor bundle and its root.
func siblingIssuerCA(t *testing.T) (issuer ca.TrustedCA, anchorPEM []byte, root *x509.Certificate) {
	t.Helper()
	backend, err := newSoftwareBackend(storage.NewMemory(), storage.NewMemory())
	require.NoError(t, err)
	certStore, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	issuer, err = ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:           clusterCAConfig(),
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		CertStore:        certStore,
		SerialGen:        ca.NewSerialGenerator(ca.NewMemoryStorage()),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
	})
	require.NoError(t, err)
	require.NoError(t, issuer.Init(context.Background()))
	anchorPEM, err = issuer.CABundle()
	require.NoError(t, err)
	root, err = issuer.TrustedRoot()
	require.NoError(t, err)
	return issuer, anchorPEM, root
}

// enrolledFrom returns what an enrollment through issuer delivers for the node
// of p: its certificate, then the cluster intermediate and the root.
func enrolledFrom(t *testing.T, p *Provisioner, issuer ca.TrustedCA, root *x509.Certificate, signer crypto.Signer) *acmeclient.EnrollmentResult {
	t.Helper()
	bundle, err := issuer.CABundle()
	require.NoError(t, err)
	leaf, issuers, err := p.issueNodeLeaf(context.Background(), issuer, bundle, signer)
	require.NoError(t, err)
	clusterCert := issuers[0]
	require.Equal(t, clusterIntermediateCN, clusterCert.Subject.CommonName)
	return &acmeclient.EnrollmentResult{
		IDevIDCertificate: leaf,
		Chain:             []*x509.Certificate{clusterCert, root},
	}
}

// joinerWithKey returns a provisioner and the key its certificate is issued for.
func joinerWithKey(t *testing.T) (*Provisioner, crypto.Signer) {
	t.Helper()
	p, err := New(firstNodeOptions(t, t.TempDir(), softwareBackends(t)), testLogger())
	require.NoError(t, err)
	backend, err := p.nodeKeyBackend()
	require.NoError(t, err)
	signer, err := p.nodeSigner(context.Background(), backend.KeyProvider())
	require.NoError(t, err)
	return p, signer
}

// TestAdoptEnrollment_SiblingClusterIssuer joins with a certificate from a
// cluster intermediate the bootstrapped bundle does not list. A peer that
// trusts only the root verifies what the node presents, both after the
// enrollment and after a restart on the cached identity.
func TestAdoptEnrollment_SiblingClusterIssuer(t *testing.T) {
	issuer, anchorPEM, root := siblingIssuerCA(t)
	p, signer := joinerWithKey(t)
	enrollment := enrolledFrom(t, p, issuer, root, signer)
	clusterCert := enrollment.Chain[0]
	for _, listed := range anchorIntermediates(anchorPEM) {
		require.False(t, listed.Equal(clusterCert), "the bundle must not list the cluster issuer")
	}

	enrolled, err := p.adoptEnrollment(enrollment, anchorPEM, signer)
	require.NoError(t, err)

	leafChainPEM, cachedAnchorPEM, ok := p.loadCachedIdentity()
	require.True(t, ok)
	assert.Equal(t, anchorPEM, cachedAnchorPEM, "the delivered chain adds nothing to the anchor")
	restarted, err := p.resultFromCache(context.Background(), leafChainPEM, cachedAnchorPEM)
	require.NoError(t, err)
	assert.Equal(t, certsToPEM(root), restarted.MTLS.CACert, "the root is the only anchor")

	want := [][]byte{enrollment.IDevIDCertificate.Raw, clusterCert.Raw}
	assert.Equal(t, want, enrolled.Certificate)
	assert.Equal(t, want, restarted.MTLS.Certificate.Certificate)
	_, err = enrolled.Leaf.Verify(x509.VerifyOptions{
		Roots:         certPool(root),
		Intermediates: certPool(clusterCert),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	assert.NoError(t, err)
}

// TestAdoptEnrollment_RefusesAnotherRoot delivers a whole and valid chain that
// ends at a root the node did not bootstrap. Neither that root nor an
// intermediate below it becomes an anchor, and nothing is cached.
func TestAdoptEnrollment_RefusesAnotherRoot(t *testing.T) {
	_, anchorPEM, root := siblingIssuerCA(t)
	foreign, _, foreignRoot := siblingIssuerCA(t)
	p, signer := joinerWithKey(t)
	delivered := enrolledFrom(t, p, foreign, foreignRoot, signer)
	_, err := delivered.IDevIDCertificate.Verify(x509.VerifyOptions{
		Roots:         certPool(foreignRoot),
		Intermediates: certPool(delivered.Chain[0]),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err, "the chain is refused for its root alone")

	for name, chain := range map[string][]*x509.Certificate{
		"ends at the other root":            delivered.Chain,
		"without the other root":            delivered.Chain[:1],
		"followed by the bootstrapped root": append(append([]*x509.Certificate{}, delivered.Chain...), root),
		"no issuer delivered":               nil,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := p.adoptEnrollment(&acmeclient.EnrollmentResult{
				IDevIDCertificate: delivered.IDevIDCertificate, Chain: chain,
			}, anchorPEM, signer)
			var mismatch *ErrAnchorMismatch
			require.ErrorAs(t, err, &mismatch)
			_, _, cached := p.loadCachedIdentity()
			assert.False(t, cached)
		})
	}
}

// TestAdoptEnrollment_RefusesAnotherKey verifies a delivered certificate for a
// key the node does not hold is neither used nor cached.
func TestAdoptEnrollment_RefusesAnotherKey(t *testing.T) {
	issuer, anchorPEM, root := siblingIssuerCA(t)
	p, signer := joinerWithKey(t)
	_, otherKey := joinerWithKey(t)

	_, err := p.adoptEnrollment(enrolledFrom(t, p, issuer, root, otherKey), anchorPEM, signer)
	var mismatch *ErrAnchorMismatch
	require.ErrorAs(t, err, &mismatch)
	assert.Contains(t, mismatch.Reason, "public key")

	_, err = p.adoptEnrollment(&acmeclient.EnrollmentResult{}, anchorPEM, signer)
	require.ErrorAs(t, err, &mismatch)
	_, _, cached := p.loadCachedIdentity()
	assert.False(t, cached)
}

// renewedChain is a node certificate below two intermediates. The upper one was
// renewed with its key, so its expired and its valid certificate both fit.
type renewedChain struct {
	leaf, issuer, expired, renewed, root *x509.Certificate
}

// newRenewedChain issues a renewedChain for the node of p and the key of signer.
func newRenewedChain(t *testing.T, p *Provisioner, signer crypto.Signer) renewedChain {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	rootKey, upperKey, issuerKey := newKey(), newKey(), newKey()
	serial := int64(0)
	issue := func(cn string, validFor time.Duration, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
		serial++
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(validFor),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		if cn == "node" {
			uri, err := url.Parse(p.expectedNodeURI())
			require.NoError(t, err)
			template.URIs = []*url.URL{uri}
			template.IsCA, template.KeyUsage = false, x509.KeyUsageDigitalSignature
		}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	const valid = 240 * time.Hour
	var c renewedChain
	c.root = issue("root", valid, nil, &rootKey.PublicKey, rootKey)
	c.expired = issue("upper", -time.Hour, c.root, &upperKey.PublicKey, rootKey)
	c.renewed = issue("upper", valid, c.root, &upperKey.PublicKey, rootKey)
	c.issuer = issue("issuer", valid, c.renewed, &issuerKey.PublicKey, upperKey)
	c.leaf = issue("node", valid, c.issuer, signer.Public(), issuerKey)
	return c
}

// want is the TLS chain a peer that trusts only the root can verify.
func (c renewedChain) want() [][]byte {
	return [][]byte{c.leaf.Raw, c.issuer.Raw, c.renewed.Raw}
}

// TestAdoptEnrollment_RenewedIntermediate joins with an anchor bundle that still
// holds the expired certificate of an intermediate whose renewal the enrollment
// delivers. The node presents and caches the path that verifies.
func TestAdoptEnrollment_RenewedIntermediate(t *testing.T) {
	p, signer := joinerWithKey(t)
	c := newRenewedChain(t, p, signer)
	anchorPEM := certsToPEM(c.expired, c.root)

	enrolled, err := p.adoptEnrollment(&acmeclient.EnrollmentResult{
		IDevIDCertificate: c.leaf,
		Chain:             []*x509.Certificate{c.issuer, c.renewed, c.root},
	}, anchorPEM, signer)
	require.NoError(t, err)
	assert.Equal(t, c.want(), enrolled.Certificate)

	leafChainPEM, cachedAnchorPEM, ok := p.loadCachedIdentity()
	require.True(t, ok)
	assert.Equal(t, certsToPEM(c.leaf, c.issuer, c.renewed), leafChainPEM)
	assert.Equal(t, anchorPEM, cachedAnchorPEM)
	restarted, err := p.resultFromCache(context.Background(), leafChainPEM, cachedAnchorPEM)
	require.NoError(t, err)
	assert.Equal(t, c.want(), restarted.MTLS.Certificate.Certificate)
}

// TestResultFromCache_RenewedIntermediate starts from a cache that holds both
// certificates of a renewed intermediate, and presents the valid one.
func TestResultFromCache_RenewedIntermediate(t *testing.T) {
	p, signer := joinerWithKey(t)
	c := newRenewedChain(t, p, signer)
	for name, cache := range map[string]struct{ chain, anchor []*x509.Certificate }{
		"both in the anchor bundle": {
			chain:  []*x509.Certificate{c.leaf, c.issuer},
			anchor: []*x509.Certificate{c.expired, c.renewed, c.root},
		},
		"expired one in the cached chain": {
			chain:  []*x509.Certificate{c.leaf, c.issuer, c.expired},
			anchor: []*x509.Certificate{c.renewed, c.root},
		},
		"expired one in the anchor bundle": {
			chain:  []*x509.Certificate{c.leaf, c.issuer, c.renewed},
			anchor: []*x509.Certificate{c.expired, c.root},
		},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := p.resultFromCache(context.Background(), certsToPEM(cache.chain...), certsToPEM(cache.anchor...))
			require.NoError(t, err)
			assert.Equal(t, c.want(), res.MTLS.Certificate.Certificate)
		})
	}
}

// renewedIssuer is a first node's CA whose bundle lists both certificates of a
// renewed intermediate, the expired one first.
type renewedIssuer struct {
	CAIssuer
	chain renewedChain
}

func (r renewedIssuer) CABundle() ([]byte, error) {
	return certsToPEM(r.chain.expired, r.chain.renewed, r.chain.root), nil
}

func (r renewedIssuer) CACertificate() (*x509.Certificate, error) { return r.chain.issuer, nil }

func (r renewedIssuer) SignCSR(context.Context, []byte, *ca.SignOptions) (*x509.Certificate, error) {
	return r.chain.leaf, nil
}

// TestProvisionFirstNode_RenewedIntermediate issues the first node's
// certificate below a renewed intermediate.
func TestProvisionFirstNode_RenewedIntermediate(t *testing.T) {
	p, signer := joinerWithKey(t)
	c := newRenewedChain(t, p, signer)
	p.opts.CA, p.opts.CAConfig, p.opts.ClusterCACN = renewedIssuer{chain: c}, nil, ""

	res, err := p.provisionFirstNode(context.Background())
	require.NoError(t, err)
	assert.Equal(t, c.want(), res.MTLS.Certificate.Certificate)
}
