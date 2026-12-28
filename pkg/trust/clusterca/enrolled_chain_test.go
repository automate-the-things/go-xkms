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
	"crypto/x509"
	"testing"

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
	leaf, clusterCert, err := p.issueNodeLeaf(context.Background(), issuer, signer)
	require.NoError(t, err)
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
