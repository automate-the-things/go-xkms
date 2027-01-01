// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

// clusterOfflineRoot is the key and certificate the offline signing
// ceremony holds; the node only ever reads the certificate file.
type clusterOfflineRoot struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	file string
}

func newClusterOfflineRoot(t *testing.T, cn string) *clusterOfflineRoot {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return &clusterOfflineRoot{key: key, cert: cert, file: file}
}

func (r *clusterOfflineRoot) sign(t *testing.T, csrPEM []byte, endorsementCN string) []byte {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if csr.Subject.CommonName == endorsementCN {
		template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{ca.OIDTCGKpEKCertificate}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, r.cert, csr.PublicKey, r.key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestProvisionACME_FirstNode_OfflineRootWaitsThenResumes (go-xkms#3061): the
// first node of a cluster under an offline root never needs the root's key.
// Its first start keeps the waiting state on disk (the children's keys in
// their keystores, their signing requests in the data directory) and stops
// awaiting the signed certificates; the start after the offline signing
// imports them and issues the node certificate under the offline root.
// TestProvisionACME_OfflineRequestFilesDistinctPerIdentity (#3426): two
// children of the offline root whose common names sanitise to the same
// string ("... Platform CA" and "... Platform_CA") each keep their own
// signing request, so the number of request files equals the number of
// children waiting.
// TestVerifyLeafAgainstAnchor_IntermediateIsNeverAnAnchor (#3426): a bundle
// that carries an intermediate whose root is absent does not make the
// intermediate a trust anchor; a leaf under it fails verification.
func TestVerifyLeafAgainstAnchor_IntermediateIsNeverAnAnchor(t *testing.T) {
	trusted := newClusterOfflineRoot(t, "Trusted Root")
	foreign := newClusterOfflineRoot(t, "Foreign Root")

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	intCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Foreign Issuer"}}, intKey)
	require.NoError(t, err)
	intPEM := foreign.sign(t, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: intCSR}), "")
	intBlock, _ := pem.Decode(intPEM)
	intCert, err := x509.ParseCertificate(intBlock.Bytes)
	require.NoError(t, err)

	p := &Provisioner{opts: &Options{TrustDomain: "test.cluster", NodeID: 1}}
	uri, err := url.Parse(p.expectedNodeURI())
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "raft-node-1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{uri},
	}, intCert, leafKey.Public(), intKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: trusted.cert.Raw}), intPEM...)
	_, err = p.verifyLeafAgainstAnchor(leaf, anchorIntermediates(bundle), bundle)
	var mismatch *ErrAnchorMismatch
	require.ErrorAs(t, err, &mismatch, "an intermediate of the bundle is not a trust anchor")

	// The same leaf verifies once its real root is the anchor.
	foreignBundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: foreign.cert.Raw}), intPEM...)
	_, err = p.verifyLeafAgainstAnchor(leaf, anchorIntermediates(foreignBundle), foreignBundle)
	require.NoError(t, err)
}

func TestProvisionACME_OfflineRequestFilesDistinctPerIdentity(t *testing.T) {
	dataDir := t.TempDir()
	backends := softwareBackends(t)
	root := newClusterOfflineRoot(t, "Cluster Test Root CA")

	opts := firstNodeOptions(t, dataDir, backends)
	opts.CAConfig.Identity[0].Keys = nil
	opts.CAConfig.Identity[0].CertificateFile = root.file
	twinKeys := ca.DefaultKeyConfig()
	twinKeys[0].KeyType = "CA"
	twin := opts.CAConfig.Identity[1]
	twin.Subject.CommonName = "Cluster Test Platform_CA"
	twin.Keys = twinKeys
	opts.CAConfig.Identity = append(opts.CAConfig.Identity, twin)
	require.Equal(t, offlineRequestFileName("Cluster Test Platform CA")[:len("Cluster_Test_Platform_CA")],
		offlineRequestFileName("Cluster Test Platform_CA")[:len("Cluster_Test_Platform_CA")])

	p, err := New(opts, testLogger())
	require.NoError(t, err)
	_, err = p.Provision(context.Background())
	require.ErrorIs(t, err, ca.ErrAwaitingIssuedCA)

	requests, err := filepath.Glob(filepath.Join(dataDir, offlineRequestsDir, "*.pem"))
	require.NoError(t, err)
	assert.Len(t, requests, 4, "one request file per waiting child, twins included")
	subjects := map[string]bool{}
	for _, path := range requests {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		block, _ := pem.Decode(data)
		require.NotNil(t, block)
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		require.NoError(t, err)
		subjects[csr.Subject.CommonName] = true
	}
	assert.True(t, subjects["Cluster Test Platform CA"])
	assert.True(t, subjects["Cluster Test Platform_CA"])
}

func TestProvisionACME_FirstNode_OfflineRootWaitsThenResumes(t *testing.T) {
	dataDir := t.TempDir()
	backends := softwareBackends(t)
	const rootCN = "Cluster Test Root CA"
	root := newClusterOfflineRoot(t, rootCN)

	options := func() *Options {
		opts := firstNodeOptions(t, dataDir, backends)
		opts.CAConfig.Identity[0].Keys = nil
		opts.CAConfig.Identity[0].CertificateFile = root.file
		return opts
	}
	endorsementCN := options().CAConfig.Identity[2].Subject.CommonName

	p1, err := New(options(), testLogger())
	require.NoError(t, err)
	_, err = p1.Provision(context.Background())
	require.ErrorIs(t, err, ca.ErrAwaitingIssuedCA)

	requests, err := filepath.Glob(filepath.Join(dataDir, offlineRequestsDir, "*.pem"))
	require.NoError(t, err)
	require.Len(t, requests, 3, "one request per child of the offline root")

	// A second start before the signing waits again, with the same keys.
	p2, err := New(options(), testLogger())
	require.NoError(t, err)
	_, err = p2.Provision(context.Background())
	require.ErrorIs(t, err, ca.ErrAwaitingIssuedCA)
	again, err := filepath.Glob(filepath.Join(dataDir, offlineRequestsDir, "*.pem"))
	require.NoError(t, err)
	require.Equal(t, requests, again)

	// The offline ceremony signs every request; the operator drops the
	// certificates into the issued directory.
	issuedDir := filepath.Join(dataDir, offlineIssuedDir)
	require.NoError(t, os.MkdirAll(issuedDir, 0o700))
	for _, path := range requests {
		csrPEM, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(issuedDir, filepath.Base(path)), root.sign(t, csrPEM, endorsementCN), 0o600))
	}

	p3, err := New(options(), testLogger())
	require.NoError(t, err)
	res, err := p3.Provision(context.Background())
	require.NoError(t, err)
	require.NotNil(t, res.MTLS)
	leaf := res.MTLS.Certificate.Leaf
	require.NotNil(t, leaf)
	assert.Equal(t, "Cluster Test Cluster CA", leaf.Issuer.CommonName)

	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	intermediates := x509.NewCertPool()
	for _, der := range res.MTLS.Certificate.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		intermediates.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err, "the node certificate chains to the offline root")

	// Raft trusts only the offline root (#3426): no intermediate of the
	// bundle is an anchor.
	anchors := anchorRootsPEM(res.MTLS.CACert)
	assert.Equal(t, string(res.MTLS.CACert), string(anchors))
	block, rest := pem.Decode(res.MTLS.CACert)
	require.NotNil(t, block)
	assert.Equal(t, root.cert.Raw, block.Bytes)
	assert.Empty(t, rest)

	_, err = os.Stat(StagedCACertsPath(dataDir))
	require.NoError(t, err, "the CA certificates are staged for the runtime CA")
}
