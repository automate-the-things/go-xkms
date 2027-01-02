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
)

// usageChain is a node certificate below one intermediate key that has several
// certificates, each with its own extended key usages.
type usageChain struct {
	leaf, root *x509.Certificate
	issuers    []*x509.Certificate
}

// issuerUsage describes one certificate of the intermediate key.
type issuerUsage struct {
	validFor time.Duration
	usages   []x509.ExtKeyUsage
}

// newUsageChain issues a usageChain for the node of p and the key of signer.
func newUsageChain(t *testing.T, p *Provisioner, signer crypto.Signer, issuers ...issuerUsage) usageChain {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	sign := func(template, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) *x509.Certificate {
		template.NotBefore = time.Now().Add(-time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	caTemplate := func(serial int64, cn string, validFor time.Duration) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotAfter: time.Now().Add(validFor),
			IsCA:     true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
	}

	var c usageChain
	rootTemplate := caTemplate(1, "root", 1000*time.Hour)
	c.root = sign(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	for i, issuer := range issuers {
		template := caTemplate(int64(i)+2, "issuer", issuer.validFor)
		template.ExtKeyUsage = issuer.usages
		c.issuers = append(c.issuers, sign(template, c.root, &issuerKey.PublicKey, rootKey))
	}
	uri, err := url.Parse(p.expectedNodeURI())
	require.NoError(t, err)
	c.leaf = sign(&x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "node"},
		NotAfter: time.Now().Add(10 * time.Hour), URIs: []*url.URL{uri},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}, c.issuers[0], signer.Public(), issuerKey)
	return c
}

// TestAdoptEnrollment_PathForBothSidesOfMutualTLS joins below an intermediate
// key with two certificates, of which the one that ends the validity of its
// path later allows one side of mutual TLS only. The node presents the other,
// also after a restart.
func TestAdoptEnrollment_PathForBothSidesOfMutualTLS(t *testing.T) {
	both := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	for name, oneSided := range map[string]x509.ExtKeyUsage{
		"longer one allows server authentication only": x509.ExtKeyUsageServerAuth,
		"longer one allows client authentication only": x509.ExtKeyUsageClientAuth,
	} {
		t.Run(name, func(t *testing.T) {
			p, signer := joinerWithKey(t)
			c := newUsageChain(t, p, signer,
				issuerUsage{validFor: 9 * time.Hour, usages: []x509.ExtKeyUsage{oneSided}},
				issuerUsage{validFor: 5 * time.Hour, usages: both})
			usable := c.issuers[1]
			want := [][]byte{c.leaf.Raw, usable.Raw}

			enrolled, err := p.adoptEnrollment(&acmeclient.EnrollmentResult{
				IDevIDCertificate: c.leaf,
				Chain:             append(append([]*x509.Certificate{}, c.issuers...), c.root),
			}, certsToPEM(c.root), signer)
			require.NoError(t, err)
			require.Equal(t, want, enrolled.Certificate)
			for _, usage := range both {
				_, err := c.leaf.Verify(x509.VerifyOptions{
					Roots:         certPool(c.root),
					Intermediates: certPool(usable),
					KeyUsages:     []x509.ExtKeyUsage{usage},
				})
				assert.NoError(t, err)
			}

			restarted, err := p.resultFromCache(context.Background(),
				certsToPEM(append([]*x509.Certificate{c.leaf}, c.issuers...)...), certsToPEM(c.root))
			require.NoError(t, err)
			assert.Equal(t, want, restarted.MTLS.Certificate.Certificate)
		})
	}
}

// TestAdoptEnrollment_NoPathForBothSides refuses a certificate whose paths to
// the root each allow one side of mutual TLS only, says so, and caches nothing.
func TestAdoptEnrollment_NoPathForBothSides(t *testing.T) {
	p, signer := joinerWithKey(t)
	c := newUsageChain(t, p, signer,
		issuerUsage{validFor: 9 * time.Hour, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		issuerUsage{validFor: 5 * time.Hour, usages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})

	_, err := p.adoptEnrollment(&acmeclient.EnrollmentResult{
		IDevIDCertificate: c.leaf,
		Chain:             append(append([]*x509.Certificate{}, c.issuers...), c.root),
	}, certsToPEM(c.root), signer)
	var mismatch *ErrAnchorMismatch
	require.ErrorAs(t, err, &mismatch)
	assert.Contains(t, mismatch.Reason, "no path allows both TLS client and TLS server authentication")
	_, _, cached := p.loadCachedIdentity()
	assert.False(t, cached)
}

// bothTLSUsages are the extended key usages of a cluster node's certificate.
var bothTLSUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}

// newTestKey generates a key for a test certificate.
func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// testCA is a CA certificate with its key.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newTestCA issues a CA certificate named subject over key, signed by parent
// or by itself when parent is nil. A negative validFor gives an expired one.
func newTestCA(t *testing.T, subject pkix.Name, key *ecdsa.PrivateKey, parent *testCA, validFor time.Duration, usages ...x509.ExtKeyUsage) *testCA {
	t.Helper()
	return newTestCAFrom(t, &x509.Certificate{
		Subject: subject, NotAfter: time.Now().Add(validFor), ExtKeyUsage: usages,
	}, key, parent)
}

// newTestCAFrom is newTestCA for a template that holds the subject, the end of
// validity and any restriction of the certificate.
func newTestCAFrom(t *testing.T, template *x509.Certificate, key *ecdsa.PrivateKey, parent *testCA) *testCA {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	template.SerialNumber, template.NotBefore = serial, time.Now().Add(-2*time.Hour)
	template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
	if parent == nil {
		parent = &testCA{cert: template, key: key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &key.PublicKey, parent.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

// newNodeLeaf issues the certificate of node uri over pub.
func (c *testCA) newNodeLeaf(t *testing.T, uri string, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	nodeURI, err := url.Parse(uri)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "node"}, URIs: []*url.URL{nodeURI},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: bothTLSUsages,
	}, c.cert, pub, c.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return leaf
}

// TestVerifyLeaf_IntermediateSharesParentKey verifies a node below an
// intermediate that has its parent's key under another name, so its own key
// verifies its signature. It is no root: the node presents it, and a usage
// restriction of its parent applies.
func TestVerifyLeaf_IntermediateSharesParentKey(t *testing.T) {
	p, signer := joinerWithKey(t)
	for name, parentUsages := range map[string][]x509.ExtKeyUsage{
		"parent without restriction":       nil,
		"parent for server authentication": {x509.ExtKeyUsageServerAuth},
	} {
		t.Run(name, func(t *testing.T) {
			sharedKey := newTestKey(t)
			root := newTestCA(t, pkix.Name{CommonName: "root"}, newTestKey(t), nil, 100*time.Hour)
			parent := newTestCA(t, pkix.Name{CommonName: "parent"}, sharedKey, root, 50*time.Hour, parentUsages...)
			child := newTestCA(t, pkix.Name{CommonName: "child"}, sharedKey, parent, 50*time.Hour)
			require.NoError(t, child.cert.CheckSignatureFrom(child.cert))
			bundle := certsToPEM(child.cert, parent.cert, root.cert)

			assert.Equal(t, []*x509.Certificate{child.cert, parent.cert}, anchorIntermediates(bundle))
			assert.Equal(t, certsToPEM(root.cert), anchorRootsPEM(bundle))

			path, err := p.verifyLeafAgainstAnchor(child.newNodeLeaf(t, p.expectedNodeURI(), signer.Public()),
				anchorIntermediates(bundle), bundle)
			if parentUsages == nil {
				require.NoError(t, err)
				assert.Equal(t, []*x509.Certificate{child.cert, parent.cert}, path)
				return
			}
			var mismatch *ErrAnchorMismatch
			require.ErrorAs(t, err, &mismatch)
			assert.Contains(t, mismatch.Reason, "no path allows both TLS client and TLS server authentication")
			assert.Nil(t, path)
		})
	}
}

// bundleCA is a CA that only serves its bundle.
type bundleCA struct {
	CAIssuer
	bundle []byte
}

func (c bundleCA) CABundle() ([]byte, error) { return c.bundle, nil }

// TestBundleRoot_IntermediateSharesRootKey looks up an offline root whose
// common name and key an intermediate of the bundle has too.
func TestBundleRoot_IntermediateSharesRootKey(t *testing.T) {
	root := newTestCA(t, pkix.Name{CommonName: "root"}, newTestKey(t), nil, 100*time.Hour)
	child := newTestCA(t, pkix.Name{CommonName: "root", Organization: []string{"issuing"}}, root.key, root, 50*time.Hour)

	found, err := bundleRoot(bundleCA{bundle: certsToPEM(child.cert, root.cert)}, "root")
	require.NoError(t, err)
	assert.Equal(t, root.cert, found)
}
