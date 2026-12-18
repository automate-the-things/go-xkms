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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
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
	adminCert := filepath.Join(cfg.Datastore.Path, adminCertFilename)
	require.NoFileExists(t, adminCert, "first-boot waits for the import")

	// The unified listener's module handlers bind while the CA waits: no
	// server certificate is needed to serve the exchange (#3426).
	require.Nil(t, s.restServer)
	moduleREST := s.ModuleRESTServer()
	require.NotNil(t, moduleREST, "the module REST surface binds before the import")

	// The exchange goes through the servicer every listener hands its
	// requests to, as the system tenant's security officer.
	require.NotNil(t, s.xkmsService)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "so@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
	list, err := s.xkmsService.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	require.NotEmpty(t, list.Requests)
	for _, req := range list.Requests {
		_, err := s.xkmsService.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{
			CertificatePEM: root.sign(t, req.CSRPEM, endorsementCN),
		})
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
	}, 15*time.Second, 20*time.Millisecond, "the unified listener serves a certificate that chains to the offline root")

	require.Same(t, moduleREST, s.ModuleRESTServer())

	// First-boot ran after the import: the administrator's credential
	// chains to the offline root.
	require.Eventually(t, func() bool {
		_, err := os.Stat(adminCert)
		return err == nil
	}, 15*time.Second, 20*time.Millisecond, "first-boot writes the administrator's certificate after the import")
	data, err := os.ReadFile(adminCert)
	require.NoError(t, err)
	var chain []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		chain = append(chain, c)
	}
	require.NotEmpty(t, chain)
	intermediates := x509.NewCertPool()
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err = chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err)
}


// TestDaemon_OfflineRootLocalImportWithoutAdministrator (#3426): a fresh
// deployment has no administrator until first-boot runs after the import, so
// no caller can use the protected import API. The daemon writes the signing
// requests under the data directory and imports the certificates the
// operator places there; first-boot then creates the administrator, whose
// credential chains to the offline root. No identity is supplied.
func TestDaemon_OfflineRootLocalImportWithoutAdministrator(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	const rootCN = "Daemon Local Offline Root"
	root := newDaemonOfflineRoot(t, rootCN)
	cfg := reproCA793Config(t, t.TempDir())
	caCfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	caCfg.Identity[0].Subject = ca.Subject{CommonName: rootCN}
	caCfg.Identity[0].Keys = nil
	caCfg.Identity[0].CertificateFile = root.file
	cfg.CA = caCfg
	endorsementCN := caCfg.Identity[2].Subject.CommonName

	s, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = s.Shutdown() }()
	require.False(t, s.ca.IsInitialized())
	adminCert := filepath.Join(cfg.Datastore.Path, adminCertFilename)
	require.NoFileExists(t, adminCert)

	requests, err := filepath.Glob(filepath.Join(cfg.Datastore.Path, offlineCARequestsDir, "*.csr.pem"))
	require.NoError(t, err)
	require.NotEmpty(t, requests, "the waiting children's requests are written under the data directory")

	issuedDir := filepath.Join(cfg.Datastore.Path, offlineCAIssuedDir)
	require.NoError(t, os.MkdirAll(issuedDir, 0o700))
	for _, path := range requests {
		csrPEM, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(issuedDir, filepath.Base(path)+".crt"), root.sign(t, csrPEM, endorsementCN), 0o600))
	}

	require.Eventually(t, func() bool {
		_, err := os.Stat(adminCert)
		return err == nil
	}, 20*time.Second, 20*time.Millisecond, "the staged certificates are imported and first-boot creates the administrator")
	require.True(t, s.ca.IsInitialized())
}
