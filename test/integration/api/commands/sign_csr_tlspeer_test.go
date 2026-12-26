package commands

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestVerifyTLSPeerCertificate: the check of the ca-sign-csr-tls-peer cell
// passes only for a tls-peer certificate on the seeded request's key.
func TestVerifyTLSPeerCertificate(t *testing.T) {
	dir := t.TempDir()
	if err := seedTLSPeerCSR(dir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, matrixTLSPeerCSRFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(data)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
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
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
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

	if err := verifyTLSPeerCertificate(dir, output(same, csr.PublicKey)); err != nil {
		t.Errorf("a tls-peer certificate failed: %v", err)
	}
	for name, stdout := range map[string]string{
		"no certificate":  "Serial Number: 1\n",
		"another key":     output(same, &caKey.PublicKey),
		"server only":     output(func(c *x509.Certificate) { c.ExtKeyUsage = c.ExtKeyUsage[:1] }, csr.PublicKey),
		"default profile": output(func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }, csr.PublicKey),
		"CA":              output(func(c *x509.Certificate) { c.IsCA = true }, csr.PublicKey),
	} {
		if err := verifyTLSPeerCertificate(dir, stdout); err == nil {
			t.Errorf("%s: the output passed", name)
		}
	}
}
