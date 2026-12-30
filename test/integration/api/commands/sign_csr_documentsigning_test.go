package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestVerifyDocumentSigningCertificate: the check of the
// ca-sign-csr-document-signing cell passes only for a document-signing
// certificate on the seeded request's key.
func TestVerifyDocumentSigningCertificate(t *testing.T) {
	dir := t.TempDir()
	if err := seedDocumentSigningCSR(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, matrixDocumentCSRFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(csr.DNSNames) != 0 {
		t.Errorf("the seeded request carries DNS names %v, which the profile refuses", csr.DNSNames)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	output := func(change func(*x509.Certificate), pub any) string {
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               csr.Subject,
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 36}},
			BasicConstraintsValid: true,
		}
		change(tmpl)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return "Serial Number: 1\n" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	same := func(*x509.Certificate) {}

	if err := verifyDocumentSigningCertificate(dir, output(same, csr.PublicKey)); err != nil {
		t.Errorf("a document-signing certificate failed: %v", err)
	}
	for name, stdout := range map[string]string{
		"no certificate": "Serial Number: 1\n",
		"another key":    output(same, &caKey.PublicKey),
		"no usage":       output(func(c *x509.Certificate) { c.UnknownExtKeyUsage = nil }, csr.PublicKey),
		"a second usage": output(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }, csr.PublicKey),
		"key usage":      output(func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageKeyEncipherment }, csr.PublicKey),
		"CA":             output(func(c *x509.Certificate) { c.IsCA = true }, csr.PublicKey),
	} {
		if err := verifyDocumentSigningCertificate(dir, stdout); err == nil {
			t.Errorf("%s: the output passed", name)
		}
	}
}
