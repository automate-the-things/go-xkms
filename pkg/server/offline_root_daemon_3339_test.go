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

package server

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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// daemonOfflineRoot is the key and certificate an offline signing ceremony
// holds; the daemon under test only ever reads the certificate file.
type daemonOfflineRoot struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	file string
}

func newDaemonOfflineRoot(t *testing.T, cn string) *daemonOfflineRoot {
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
	return &daemonOfflineRoot{key: key, cert: cert, file: file}
}

// sign is the offline ceremony for one request: a CA certificate with path
// length 0, the endorsement usage for the TPM endorsement intermediate.
func (r *daemonOfflineRoot) sign(t *testing.T, csrPEM []byte, endorsementCN string) []byte {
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

// TestDaemon_OfflineRootEmptyStoreServesImportThenTLS (go-xkms#3061): a
// daemon started on an empty store under an offline root starts while its
// CA waits, serves the import, and then serves the CA-issued TLS
// certificate on its unified listener without a restart.
func TestDaemon_OfflineRootEmptyStoreServesImportThenTLS(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	const rootCN = "Daemon Offline Root"
	root := newDaemonOfflineRoot(t, rootCN)
	cfg := reproCA793Config(t, t.TempDir())
	caCfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	caCfg.Identity[0].Subject = ca.Subject{CommonName: rootCN}
	caCfg.Identity[0].Keys = nil
	caCfg.Identity[0].CertificateFile = root.file
	cfg.CA = caCfg
	endorsementCN := caCfg.Identity[2].Subject.CommonName

	s, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err, "a CA waiting for its offline-signed certificates is not a failed start")
	defer func() { _ = s.Shutdown() }()
	require.NotNil(t, s.ca)
	require.False(t, s.ca.IsInitialized())

	offline, ok := s.ca.(ca.OfflineRootCA)
	require.True(t, ok)
	ctx := context.Background()
	requests, err := offline.OfflineSigningRequests(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, requests)
	for _, req := range requests {
		_, err := offline.ImportIssuedCA(ctx, root.sign(t, req.CSR, endorsementCN))
		require.NoError(t, err, req.CommonName)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root.cert)
	require.Eventually(t, func() bool {
		s.mu.Lock()
		provider := s.unifiedTLS
		s.mu.Unlock()
		if provider == nil {
			return false
		}
		served := provider.cert.Load()
		if served == nil || len(served.Certificate) == 0 {
			return false
		}
		leaf, err := x509.ParseCertificate(served.Certificate[0])
		if err != nil {
			return false
		}
		intermediates := x509.NewCertPool()
		for _, der := range served.Certificate[1:] {
			if c, err := x509.ParseCertificate(der); err == nil {
				intermediates.AddCert(c)
			}
		}
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		return err == nil
	}, 10*time.Second, 20*time.Millisecond, "the unified listener serves a certificate that chains to the offline root")
}
