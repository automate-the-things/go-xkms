package server

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// CompleteAdminCredentialFrom completes admin-cert.pem in dataDir with the
// intermediate certificates of the CA's bundle (see
// completeAdminCredentialChain). A CA that exposes no bundle, or whose bundle
// cannot be read yet (an offline hierarchy still awaiting its import),
// leaves the credential as it is.
func CompleteAdminCredentialFrom(dataDir string, caInstance any, logger *slog.Logger) error {
	src, ok := caInstance.(caBundleSource)
	if !ok || src == nil {
		return nil
	}
	bundle, err := src.CABundle()
	if err != nil {
		logger.Debug("admin credential: CA bundle unavailable; chain not completed", slog.Any("error", err))
		return nil
	}
	return completeAdminCredentialChain(dataDir, bundle, logger)
}

// completeAdminCredentialChain rewrites admin-cert.pem so it holds the
// administrator's leaf followed by every intermediate up to (not including)
// the CA bundle's root (#3405).
//
// Under an offline root the unified listener trusts the bundle's roots only,
// so a client presenting a leaf issued by an intermediate must send that
// intermediate too: tls.LoadX509KeyPair, which the SDK and the CLI use, sends
// every certificate of the file. The administrator certificate first-boot
// issues is a single leaf, so this runs after the credential is written and
// on every start: a credential written by an earlier version is migrated in
// place. A credential that does not verify against the bundle is left
// unchanged and reported, never removed. The credential `xkmsd init` wrote
// chains to the init ceremony's own root, which the listener also accepts, so
// it is complete as it stands and nothing is reported.
func completeAdminCredentialChain(dataDir string, caBundlePEM []byte, logger *slog.Logger) error {
	if dataDir == "" || len(bytes.TrimSpace(caBundlePEM)) == 0 {
		return nil
	}
	certPath := filepath.Join(dataDir, adminCertFilename)
	data, err := os.ReadFile(certPath) // #nosec G304 -- fixed name under the configured data directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return &AdminCredentialError{Path: certPath, Err: err}
	}
	if chainsToCeremonyRoot(dataDir, data, logger) {
		logger.Debug("admin credential: issued by the init ceremony root; chain complete", slog.String("cert", certPath))
		return nil
	}
	out, intermediates, changed := completedCredentialPEM(data, caBundlePEM, certPath, logger)
	if !changed {
		return nil
	}
	if err := fsutil.WriteFileAtomic(certPath, out, 0o644); err != nil { // #nosec G306 -- a certificate is public
		return &AdminCredentialError{Path: certPath, Err: err}
	}
	logger.Info("admin credential: certificate chain completed to the CA root",
		slog.String("cert", certPath), slog.Int("intermediates", intermediates))
	return nil
}

// chainsToCeremonyRoot reports whether the credential, with only the
// intermediates it carries, verifies for client authentication against the
// root `xkmsd init` wrote into dataDir (see ceremonyRootBundleName). A node
// that was never initialized by a ceremony has no such root.
func chainsToCeremonyRoot(dataDir string, certPEM []byte, logger *slog.Logger) bool {
	path := filepath.Join(dataDir, ceremonyRootBundleName)
	bundle, err := os.ReadFile(path) // #nosec G304 -- fixed name under the configured data directory
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			logger.Warn("admin credential: the init ceremony root cannot be read",
				slog.String("bundle", path), slog.Any("error", err))
		}
		return false
	}
	held := pemCertificates(certPEM)
	if len(held) == 0 {
		return false
	}
	roots := x509.NewCertPool()
	for _, c := range pemCertificates(bundle) {
		if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			roots.AddCert(c)
		}
	}
	intermediates := x509.NewCertPool()
	for _, c := range held[1:] {
		intermediates.AddCert(c)
	}
	_, err = held[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err == nil
}

// completedCredentialPEM returns certPEM with the administrator's leaf
// followed by every intermediate up to (not including) the bundle's root,
// the number of intermediates, and whether that differs from certPEM. A
// credential that does not verify against the bundle is returned unchanged
// and reported; certPath only names it in the log.
func completedCredentialPEM(certPEM, caBundlePEM []byte, certPath string, logger *slog.Logger) ([]byte, int, bool) {
	if len(bytes.TrimSpace(caBundlePEM)) == 0 {
		return certPEM, 0, false
	}
	held := pemCertificates(certPEM)
	if len(held) == 0 {
		logger.Warn("admin credential: no certificate in the credential file; left unchanged", slog.String("cert", certPath))
		return certPEM, 0, false
	}

	roots := x509.NewCertPool()
	intermediates := x509.NewCertPool()
	rootCount := 0
	for _, c := range pemCertificates(caBundlePEM) {
		if bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			roots.AddCert(c)
			rootCount++
			continue
		}
		intermediates.AddCert(c)
	}
	if rootCount == 0 {
		return certPEM, 0, false
	}
	for _, c := range held[1:] {
		intermediates.AddCert(c)
	}

	leaf := held[0]
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		logger.Warn("admin credential: the certificate does not verify against the CA bundle; left unchanged",
			slog.String("cert", certPath), slog.Any("error", err))
		return certPEM, 0, false
	}
	chain := chains[0]
	for _, c := range chains[1:] {
		if len(c) < len(chain) {
			chain = c
		}
	}
	want := chain[:len(chain)-1]
	if sameCertificates(held, want) {
		return certPEM, len(want) - 1, false
	}

	var out []byte
	for _, c := range want {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out, len(want) - 1, true
}

// pemCertificates parses every CERTIFICATE block of data, skipping blocks
// that do not parse.
func pemCertificates(data []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for rest := data; len(rest) > 0; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	return certs
}

func sameCertificates(a, b []*x509.Certificate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}
