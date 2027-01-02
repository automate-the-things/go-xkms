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
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// groupIntermediateCN is the parent of the cluster CA in groupedCAConfig.
const groupIntermediateCN = "Cluster Test Group CA"

// groupedCAConfig is clusterCAConfig with the cluster CA below a group CA of
// its own: the default issuer's bundle lists neither of the two.
func groupedCAConfig() *ca.MultiIdentityCAConfig {
	cfg := clusterCAConfig()
	cfg.Identity[0].MaxPathLength = 2
	last := len(cfg.Identity) - 1
	cluster := cfg.Identity[last]
	group := cluster
	group.Subject.CommonName = groupIntermediateCN
	group.Keys = ca.DefaultKeyConfig()
	group.Keys[0].KeyType = "CA"
	group.MaxPathLength, group.MaxPathLengthZero = 1, false
	cluster.ParentCA = groupIntermediateCN
	cfg.Identity = append(cfg.Identity[:last], group, cluster)
	return cfg
}

// TestProvisionFirstNode_ClusterIssuerUnderGroupCA founds a cluster whose named
// issuer hangs below an intermediate the CA bundle does not list. A peer that
// trusts only the root verifies what the founder presents, also after a
// restart on the cached identity.
func TestProvisionFirstNode_ClusterIssuerUnderGroupCA(t *testing.T) {
	opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
	opts.CAConfig = groupedCAConfig()
	p, err := New(opts, testLogger())
	require.NoError(t, err)

	for _, start := range []string{"founding", "restart"} {
		res, err := p.Provision(context.Background())
		require.NoError(t, err, start)
		presented := res.MTLS.Certificate.Certificate
		require.Len(t, presented, 3, start)
		pool := x509.NewCertPool()
		var names []string
		for _, der := range presented[1:] {
			cert, err := x509.ParseCertificate(der)
			require.NoError(t, err)
			pool.AddCert(cert)
			names = append(names, cert.Subject.CommonName)
		}
		assert.Equal(t, []string{clusterIntermediateCN, groupIntermediateCN}, names, start)

		roots := x509.NewCertPool()
		require.True(t, roots.AppendCertsFromPEM(res.MTLS.CACert))
		for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
			_, err = res.MTLS.Certificate.Leaf.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: pool, KeyUsages: []x509.ExtKeyUsage{usage},
			})
			assert.NoError(t, err, start)
		}
	}
}

// signCounter is a CA that counts the certificates it is asked to sign.
type signCounter struct {
	CAIssuer
	ca.IdentityIssuer
	signed int
}

func (c *signCounter) SignCSR(ctx context.Context, csrPEM []byte, opts *ca.SignOptions) (*x509.Certificate, error) {
	c.signed++
	return c.CAIssuer.SignCSR(ctx, csrPEM, opts)
}

// unreadableCA is a signCounter whose certificate store fails every read.
type unreadableCA struct{ *signCounter }

func (unreadableCA) Certificate(context.Context, *types.KeyAttributes) (*x509.Certificate, error) {
	return nil, ca.ErrCertificateNotFound
}

// TestProvisionFirstNode_UnreadableParentSignsNothing founds a cluster while
// the parent of the named issuer cannot be read: the error names it, no
// certificate is signed and no identity is cached.
func TestProvisionFirstNode_UnreadableParentSignsNothing(t *testing.T) {
	backend, err := newSoftwareBackend(storage.NewMemory(), storage.NewMemory())
	require.NoError(t, err)
	certStore, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	issuer, err := ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:           groupedCAConfig(),
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		CertStore:        certStore,
		SerialGen:        ca.NewSerialGenerator(ca.NewMemoryStorage()),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
	})
	require.NoError(t, err)
	require.NoError(t, issuer.Init(context.Background()))

	for name, wrap := range map[string]func(*signCounter) CAIssuer{
		"store fails":       func(c *signCounter) CAIssuer { return unreadableCA{c} },
		"CA reads no store": func(c *signCounter) CAIssuer { return c },
	} {
		t.Run(name, func(t *testing.T) {
			counter := &signCounter{CAIssuer: issuer, IdentityIssuer: issuer.(ca.IdentityIssuer)}
			opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
			opts.CA, opts.CAConfig = wrap(counter), nil
			p, err := New(opts, testLogger())
			require.NoError(t, err)

			_, err = p.Provision(context.Background())
			require.ErrorContains(t, err, groupIntermediateCN)
			assert.Zero(t, counter.signed)
			_, _, cached := p.loadCachedIdentity()
			assert.False(t, cached)
		})
	}
}

// storedCertificate is a CA whose certificate store answers every read with
// one certificate.
type storedCertificate struct {
	CAIssuer
	cert *x509.Certificate
}

func (c storedCertificate) Certificate(context.Context, *types.KeyAttributes) (*x509.Certificate, error) {
	return c.cert, nil
}

// TestIssuerCertificates_KeyRollover walks from a certificate that the previous key of
// the same CA signed. Its names are equal, but it is no root: the path goes on
// to the previous certificate, and fails when that is missing.
func TestIssuerCertificates_KeyRollover(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	issue := func(serial int64, cn string, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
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
	rootKey, oldKey, currentKey := newKey(), newKey(), newKey()
	root := issue(1, "root", nil, &rootKey.PublicKey, rootKey)
	previous := issue(2, "cluster", root, &oldKey.PublicKey, rootKey)
	rolled := issue(3, "cluster", previous, &currentKey.PublicKey, oldKey)
	require.Equal(t, rolled.RawSubject, rolled.RawIssuer)

	nodeURI, err := url.Parse("spiffe://test.cluster/node/127.0.0.1:8301")
	require.NoError(t, err)
	want := []*x509.Certificate{rolled, previous, root}
	path, err := issuerCertificates(context.Background(), storedCertificate{cert: rolled}, rolled, certsToPEM(previous, root), nodeURI)
	require.NoError(t, err)
	assert.Equal(t, want, path, "parent in the bundle")
	path, err = issuerCertificates(context.Background(), storedCertificate{cert: previous}, rolled, certsToPEM(root), nodeURI)
	require.NoError(t, err)
	assert.Equal(t, want, path, "parent in the store")

	path, err = issuerCertificates(context.Background(), storedCertificate{cert: rolled}, rolled, certsToPEM(root), nodeURI)
	require.ErrorContains(t, err, "cluster")
	assert.Nil(t, path)
}

// founderCA is a CA whose named cluster identity is cluster. It reads no
// stored certificates; storingFounderCA does.
type founderCA struct {
	bundle  []byte
	cluster *testCA
	signed  int
}

func (c *founderCA) CABundle() ([]byte, error)                 { return c.bundle, nil }
func (c *founderCA) CACertificate() (*x509.Certificate, error) { return c.cluster.cert, nil }

func (c *founderCA) IssuerForIdentity(context.Context, string) (crypto.Signer, *x509.Certificate, error) {
	return c.cluster.key, c.cluster.cert, nil
}

func (c *founderCA) SignCSR(_ context.Context, csrPEM []byte, opts *ca.SignOptions) (*x509.Certificate, error) {
	c.signed++
	block, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: csr.Subject, URIs: csr.URIs,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * time.Hour),
		KeyUsage: opts.KeyUsage, ExtKeyUsage: opts.ExtKeyUsage,
	}, opts.IssuerCert, csr.PublicKey, opts.Signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// storingFounderCA is a founderCA that stores one certificate under each name
// and fails the read of any other.
type storingFounderCA struct {
	*founderCA
	stored map[string]*x509.Certificate
}

func (c storingFounderCA) Certificate(_ context.Context, attrs *types.KeyAttributes) (*x509.Certificate, error) {
	if cert, ok := c.stored[attrs.CN]; ok {
		return cert, nil
	}
	return nil, ca.ErrCertificateNotFound
}

// TestProvisionFirstNode_ParentChoice founds a cluster whose issuer has a
// parent with several certificates over one name and key. The founder presents
// a usable one wherever it is, and signs nothing when there is none.
func TestProvisionFirstNode_ParentChoice(t *testing.T) {
	root := newTestCA(t, pkix.Name{CommonName: "root"}, newTestKey(t), nil, 100*time.Hour)
	groupKey, group := newTestKey(t), pkix.Name{CommonName: groupIntermediateCN}
	expired := newTestCA(t, group, groupKey, root, -time.Hour)
	serverOnly := newTestCA(t, group, groupKey, root, 90*time.Hour, x509.ExtKeyUsageServerAuth)
	usable := newTestCA(t, group, groupKey, root, 50*time.Hour, bothTLSUsages...)
	clusterKey, clusterName := newTestKey(t), pkix.Name{CommonName: clusterIntermediateCN}
	cluster := newTestCA(t, clusterName, clusterKey, usable, 40*time.Hour)
	expiredCluster := newTestCA(t, clusterName, clusterKey, usable, -time.Hour)

	stored := func(parent *testCA) map[string]*x509.Certificate {
		return map[string]*x509.Certificate{groupIntermediateCN: parent.cert, "root": root.cert}
	}
	emptyStore := map[string]*x509.Certificate{}
	const notFound, noReader = "certificate not found", "does not read stored certificates"

	for name, tc := range map[string]struct {
		issuer  *testCA // nil: cluster
		bundled []*testCA
		stored  map[string]*x509.Certificate // nil: the CA reads no store
		wantErr string
	}{
		"expired in the bundle, renewal in the store":     {bundled: []*testCA{expired}, stored: stored(usable)},
		"server-only in the bundle, renewal in the store": {bundled: []*testCA{serverOnly}, stored: stored(usable)},
		"expired and renewal in the bundle, no reader":    {bundled: []*testCA{expired, usable}},
		"server-only and renewal in the bundle":           {bundled: []*testCA{serverOnly, usable}, stored: stored(serverOnly)},
		"usable in the bundle, no reader":                 {bundled: []*testCA{usable}},
		"usable in the bundle, store fails":               {bundled: []*testCA{usable}, stored: emptyStore},
		"expired issuer, its renewal in the bundle":       {issuer: expiredCluster, bundled: []*testCA{cluster, usable}},
		"expired in the bundle, store fails":              {bundled: []*testCA{expired}, stored: emptyStore, wantErr: notFound},
		"expired in the bundle, no reader":                {bundled: []*testCA{expired}, wantErr: noReader},
		"expired in the bundle and in the store":          {bundled: []*testCA{expired}, stored: stored(expired), wantErr: "expired"},
		"server-only in the bundle and in the store": {
			bundled: []*testCA{serverOnly}, stored: stored(serverOnly), wantErr: "no path allows both",
		},
	} {
		t.Run(name, func(t *testing.T) {
			founder := &founderCA{cluster: cluster}
			if tc.issuer != nil {
				founder.cluster = tc.issuer
			}
			for _, c := range append(tc.bundled, root) {
				founder.bundle = append(founder.bundle, certsToPEM(c.cert)...)
			}
			opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
			opts.CA, opts.CAConfig = founder, nil
			if tc.stored != nil {
				opts.CA = storingFounderCA{founderCA: founder, stored: tc.stored}
			}
			p, err := New(opts, testLogger())
			require.NoError(t, err)

			res, err := p.Provision(context.Background())
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.ErrorContains(t, err, clusterIntermediateCN)
				assert.Zero(t, founder.signed)
				return
			}
			require.NoError(t, err)
			require.Len(t, res.MTLS.Certificate.Certificate, 3)
			assert.Equal(t, [][]byte{cluster.cert.Raw, usable.cert.Raw}, res.MTLS.Certificate.Certificate[1:])
			assert.Equal(t, certsToPEM(root.cert), res.MTLS.CACert)
		})
	}
}

// TestProvisionFirstNode_NameConstraints founds a cluster below certificates
// that constrain URI names. When every path excludes the node's SPIFFE URI the
// CA is never asked to sign; a path that permits it is used.
func TestProvisionFirstNode_NameConstraints(t *testing.T) {
	both := func(c *x509.Certificate) { c.ExtKeyUsage = bothTLSUsages }
	otherDomain := func(c *x509.Certificate) { both(c); c.PermittedURIDomains = []string{"other.cluster"} }
	excluded := func(c *x509.Certificate) { both(c); c.ExcludedURIDomains = []string{"test.cluster"} }
	sameDomain := func(c *x509.Certificate) { both(c); c.PermittedURIDomains = []string{"test.cluster"} }

	type restrict = func(*x509.Certificate)
	for name, tc := range map[string]struct {
		root, cluster restrict
		groups        []restrict // the certificates of the parent's key
		usable        int        // the index in groups of the presented one
		refused       bool
	}{
		"root permits another domain":            {root: otherDomain, groups: []restrict{both}, cluster: both, refused: true},
		"parent permits another domain":          {root: both, groups: []restrict{otherDomain}, cluster: both, refused: true},
		"parent excludes the domain":             {root: both, groups: []restrict{excluded}, cluster: both, refused: true},
		"cluster CA excludes the domain":         {root: both, groups: []restrict{both}, cluster: excluded, refused: true},
		"every certificate of the parent does":   {root: both, groups: []restrict{excluded, otherDomain}, cluster: both, refused: true},
		"another certificate of the parent fits": {root: both, groups: []restrict{excluded, both}, cluster: both, usable: 1},
		"all permit the domain":                  {root: sameDomain, groups: []restrict{sameDomain}, cluster: sameDomain},
	} {
		t.Run(name, func(t *testing.T) {
			issue := func(cn string, key *ecdsa.PrivateKey, parent *testCA, apply restrict) *testCA {
				template := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, NotAfter: time.Now().Add(50 * time.Hour)}
				apply(template)
				return newTestCAFrom(t, template, key, parent)
			}
			root := issue("root", newTestKey(t), nil, tc.root)
			groupKey := newTestKey(t)
			var groups []*testCA
			founder := &founderCA{bundle: certsToPEM(root.cert)}
			for _, apply := range tc.groups {
				group := issue(groupIntermediateCN, groupKey, root, apply)
				groups = append(groups, group)
				founder.bundle = append(founder.bundle, certsToPEM(group.cert)...)
			}
			founder.cluster = issue(clusterIntermediateCN, newTestKey(t), groups[0], tc.cluster)

			opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
			opts.CA, opts.CAConfig = founder, nil
			p, err := New(opts, testLogger())
			require.NoError(t, err)
			res, err := p.Provision(context.Background())
			if tc.refused {
				require.ErrorContains(t, err, clusterIntermediateCN)
				require.ErrorContains(t, err, p.expectedNodeURI())
				assert.Zero(t, founder.signed, "the CA must not be asked to sign")
				_, _, cached := p.loadCachedIdentity()
				assert.False(t, cached)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, founder.signed)
			assert.Equal(t, [][]byte{founder.cluster.cert.Raw, groups[tc.usable].cert.Raw}, res.MTLS.Certificate.Certificate[1:])
		})
	}
}

// TestProvisionFirstNode_ClusterCAIsRoot founds a cluster whose named issuer is
// the root itself, which allows no intermediate below it.
func TestProvisionFirstNode_ClusterCAIsRoot(t *testing.T) {
	root := newTestCAFrom(t, &x509.Certificate{
		Subject: pkix.Name{CommonName: clusterIntermediateCN}, NotAfter: time.Now().Add(50 * time.Hour), MaxPathLenZero: true,
	}, newTestKey(t), nil)
	opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
	opts.CA, opts.CAConfig = &founderCA{cluster: root, bundle: certsToPEM(root.cert)}, nil
	p, err := New(opts, testLogger())
	require.NoError(t, err)
	res, err := p.Provision(context.Background())
	require.NoError(t, err)
	assert.Len(t, res.MTLS.Certificate.Certificate, 1)
}

// TestProvisionFirstNode_RenewalBehindLoadedParent founds a cluster whose named
// issuer hangs below the CA's default issuer. The certificate the running CA
// loaded for that parent allows one side of mutual TLS only; the renewal over
// the same key, imported since, is used.
func TestProvisionFirstNode_RenewalBehindLoadedParent(t *testing.T) {
	ctx := context.Background()
	cfg := clusterCAConfig()
	parentCN := cfg.Identity[1].Subject.CommonName
	cfg.Identity[0].MaxPathLength = 2
	cfg.Identity[1].MaxPathLength, cfg.Identity[1].MaxPathLengthZero = 1, false
	cfg.Identity[len(cfg.Identity)-1].ParentCA = parentCN
	cfg.SelectedCA = 1

	backend, err := newSoftwareBackend(storage.NewMemory(), storage.NewMemory())
	require.NoError(t, err)
	certStore, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	params := &ca.MultiIdentityParams{
		Config:           cfg,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		CertStore:        certStore,
		SerialGen:        ca.NewSerialGenerator(ca.NewMemoryStorage()),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
	}
	created, err := ca.NewHierarchicalCA(params)
	require.NoError(t, err)
	require.NoError(t, created.Init(ctx))

	rootSigner, root, err := created.(ca.IdentityIssuer).IssuerForIdentity(ctx, cfg.Identity[0].Subject.CommonName)
	require.NoError(t, err)
	_, renewal, err := created.(ca.IdentityIssuer).IssuerForIdentity(ctx, parentCN)
	require.NoError(t, err)
	template := *renewal
	template.SerialNumber = big.NewInt(7)
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	der, err := x509.CreateCertificate(rand.Reader, &template, root, renewal.PublicKey, rootSigner)
	require.NoError(t, err)
	serverOnly, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, certStore.StoreCertificate(serverOnly))

	running, err := ca.NewHierarchicalCA(params)
	require.NoError(t, err)
	require.NoError(t, running.Load(ctx))
	require.NoError(t, certStore.StoreCertificate(renewal))
	loaded, err := running.(certificateReader).Certificate(ctx, &types.KeyAttributes{CN: parentCN})
	require.NoError(t, err)
	require.Equal(t, serverOnly.Raw, loaded.Raw, "the CA answers with the certificate it loaded")

	opts := firstNodeOptions(t, t.TempDir(), softwareBackends(t))
	opts.CA, opts.CAConfig = running, nil
	p, err := New(opts, testLogger())
	require.NoError(t, err)
	res, err := p.Provision(ctx)
	require.NoError(t, err)
	require.Len(t, res.MTLS.Certificate.Certificate, 3)
	assert.Equal(t, renewal.Raw, res.MTLS.Certificate.Certificate[2])
}
