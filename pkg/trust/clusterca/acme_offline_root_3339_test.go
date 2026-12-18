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

	_, err = os.Stat(StagedCACertsPath(dataDir))
	require.NoError(t, err, "the CA certificates are staged for the runtime CA")
}
