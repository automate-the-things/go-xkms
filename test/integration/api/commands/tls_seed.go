package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// matrixTLSLeafFile and matrixTLSCAFile are the leaf certificate and
	// its issuing CA the runner seeds for the TLS cells.
	matrixTLSLeafFile = "tls-leaf.pem"
	matrixTLSCAFile   = "tls-ca.pem"

	// matrixTLSKey is the key ID the TLS cells store the seeded certificate
	// and chain under; uniqueKeyIDs gives every run its own.
	matrixTLSKey = "it-matrix-tls-key"

	// MatrixAdminCertFile is the operator certificate admin create binds;
	// SeedAdminCertificate writes it into the run's work dir.
	MatrixAdminCertFile = "admin-operator.pem"

	// MatrixTenantAdminCertFile is the certificate tenant create binds to the
	// tenant's first admin. Its key differs from MatrixAdminCertFile's: a key
	// binds one user.
	MatrixTenantAdminCertFile = "tenant-admin.pem"
)

// SeedAdminCertificate writes a self-signed client certificate on a fresh
// P-256 key into workDir as MatrixAdminCertFile. admin create binds its SPKI
// thumbprint, so every run and transport binds a key no other one holds.
func SeedAdminCertificate(workDir string) error {
	return seedClientCertificate(workDir, MatrixAdminCertFile)
}

// SeedTenantAdminCertificate writes the certificate of the first admin tenant
// create provisions into workDir as MatrixTenantAdminCertFile, on its own
// fresh key.
func SeedTenantAdminCertificate(workDir string) error {
	return seedClientCertificate(workDir, MatrixTenantAdminCertFile)
}

// seedClientCertificate writes a self-signed client certificate on a fresh
// P-256 key into workDir as name.
func seedClientCertificate(workDir, name string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("admin key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "it-matrix-admin"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("admin certificate: %w", err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(workDir, name), data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return nil
}

// SeedTLSCertificates writes a fresh CA certificate and a leaf it signed
// into workDir, as PEM.
func SeedTLSCertificates(workDir string) error {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("CA key: %w", err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("leaf key: %w", err)
	}
	serial := func() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62)) }
	now := time.Now()

	caSerial, err := serial()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "it-matrix-tls-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("CA certificate: %w", err)
	}

	leafSerial, err := serial()
	if err != nil {
		return err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject:      pkix.Name{CommonName: "it-matrix-tls"},
		DNSNames:     []string{"it-matrix-tls.example"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("leaf certificate: %w", err)
	}

	for file, der := range map[string][]byte{matrixTLSCAFile: caDER, matrixTLSLeafFile: leafDER} {
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(filepath.Join(workDir, file), data, 0o600); err != nil {
			return fmt.Errorf("write %s: %w", file, err)
		}
	}
	return nil
}

// VerifyTLSGetOutput checks that tls get printed the seeded leaf as the
// certificate and the seeded CA in its chain.
func VerifyTLSGetOutput(workDir, stdout string) error {
	for _, f := range []string{matrixTLSLeafFile, matrixTLSCAFile} {
		want, err := os.ReadFile(filepath.Join(workDir, f))
		if err != nil {
			return fmt.Errorf("read seeded %s: %w", f, err)
		}
		if !strings.Contains(stdout, strings.TrimSpace(string(want))) {
			return fmt.Errorf("tls get output lacks the seeded %s", f)
		}
	}
	return nil
}

// withVerifyStdout sets the stdout check of a command definition.
func withVerifyStdout(def CommandDefinition, verify func(workDir, stdout string) error) CommandDefinition {
	def.VerifyStdout = verify
	return def
}
