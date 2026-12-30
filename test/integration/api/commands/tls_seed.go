package commands

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// matrixTLSLeafFile and matrixTLSCAFile are the leaf certificate and
	// its issuing CA the runner seeds for the TLS cells.
	matrixTLSLeafFile = "tls-leaf.pem"
	matrixTLSCAFile   = "tls-ca.pem"

	// matrixTLSPeerCSRFile is the certificate request the runner seeds for
	// the ca sign-csr cell of the tls-peer profile.
	matrixTLSPeerCSRFile = "tls-peer.csr"

	// matrixDocumentCSRFile is the certificate request the runner seeds for
	// the ca sign-csr cell of the document-signing profile.
	matrixDocumentCSRFile = "document-signing.csr"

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

// seedTLSPeerCSR writes a certificate request on a fresh P-256 key into
// workDir, as PEM. Its common name is random: the CA refuses to issue the
// same name twice, and every transport signs its own request.
func seedTLSPeerCSR(workDir string) error {
	return seedCSR(workDir, matrixTLSPeerCSRFile, "it-matrix-peer", true)
}

// seedDocumentSigningCSR writes a certificate request as seedTLSPeerCSR does,
// but with a common name only: the document-signing profile refuses names.
func seedDocumentSigningCSR(workDir string) error {
	return seedCSR(workDir, matrixDocumentCSRFile, "it-matrix-document", false)
}

// seedCSR writes a certificate request on a fresh P-256 key into workDir as
// file. Its common name is prefix with a random suffix, repeated as a DNS
// name when dnsName is set.
func seedCSR(workDir, file, prefix string, dnsName bool) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("%s key: %w", file, err)
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	name := fmt.Sprintf("%s-%x.example", prefix, suffix)
	request := &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}
	if dnsName {
		request.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, request, key)
	if err != nil {
		return fmt.Errorf("%s request: %w", file, err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if err := os.WriteFile(filepath.Join(workDir, file), data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}
	return nil
}

// verifyTLSPeerCertificate checks that ca sign-csr printed a certificate for
// the seeded request's key, issued under the tls-peer profile: exactly server
// and client authentication, and no CA. The default profile issues the same
// two extended usages; on an EC key only tls-peer adds key encipherment.
func verifyTLSPeerCertificate(workDir, stdout string) error {
	cert, err := signedCertificate(workDir, matrixTLSPeerCSRFile, stdout)
	if err != nil {
		return err
	}
	if len(cert.ExtKeyUsage) != 2 || len(cert.UnknownExtKeyUsage) != 0 ||
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
		!slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return fmt.Errorf("extended key usage %v %v, want exactly server and client authentication", cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
	}
	if want := x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment; cert.KeyUsage != want {
		return fmt.Errorf("key usage %b, want the tls-peer profile's %b", cert.KeyUsage, want)
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		return fmt.Errorf("basic constraints present %t with CA %t, want present and no CA", cert.BasicConstraintsValid, cert.IsCA)
	}
	return nil
}

// verifyDocumentSigningCertificate checks that ca sign-csr printed a
// certificate for the seeded request's key, issued under the document-signing
// profile: digitalSignature, id-kp-documentSigning alone, and no CA.
func verifyDocumentSigningCertificate(workDir, stdout string) error {
	cert, err := signedCertificate(workDir, matrixDocumentCSRFile, stdout)
	if err != nil {
		return err
	}
	documentSigning := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}
	if len(cert.ExtKeyUsage) != 0 || len(cert.UnknownExtKeyUsage) != 1 || !cert.UnknownExtKeyUsage[0].Equal(documentSigning) {
		return fmt.Errorf("extended key usage %v %v, want exactly document signing", cert.ExtKeyUsage, cert.UnknownExtKeyUsage)
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		return fmt.Errorf("key usage %b, want digitalSignature alone", cert.KeyUsage)
	}
	if !cert.BasicConstraintsValid || cert.IsCA {
		return fmt.Errorf("basic constraints present %t with CA %t, want present and no CA", cert.BasicConstraintsValid, cert.IsCA)
	}
	return nil
}

// signedCertificate returns the certificate ca sign-csr printed, which must be
// for the key of the request seeded as csrFile.
func signedCertificate(workDir, csrFile, stdout string) (*x509.Certificate, error) {
	data, err := os.ReadFile(filepath.Join(workDir, csrFile))
	if err != nil {
		return nil, fmt.Errorf("read seeded %s: %w", csrFile, err)
	}
	csrBlock, _ := pem.Decode(data)
	if csrBlock == nil {
		return nil, fmt.Errorf("seeded %s is not PEM", csrFile)
	}
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse seeded %s: %w", csrFile, err)
	}
	block, _ := pem.Decode([]byte(stdout))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("sign-csr output carries no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse signed certificate: %w", err)
	}
	if !bytes.Equal(cert.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return nil, fmt.Errorf("the certificate is not for the seeded request's key")
	}
	return cert, nil
}

// withVerifyStdout sets the stdout check of a command definition.
func withVerifyStdout(def CommandDefinition, verify func(workDir, stdout string) error) CommandDefinition {
	def.VerifyStdout = verify
	return def
}
