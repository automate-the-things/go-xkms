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
