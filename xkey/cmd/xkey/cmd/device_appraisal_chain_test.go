package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func issueEKChainCert(t *testing.T, cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate %s: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate %s: %v", cn, err)
	}
	return cert, key
}

func TestAppraiseEKCertificateRemoteForwardsTheIssuerChain(t *testing.T) {
	root, rootKey := issueEKChainCert(t, "EK Root", true, nil, nil)
	intermediate, intermediateKey := issueEKChainCert(t, "EK Intermediate", true, root, rootKey)
	leaf, _ := issueEKChainCert(t, "EK", false, intermediate, intermediateKey)

	chainPath := filepath.Join(t.TempDir(), "ek-chain.pem")
	if err := os.WriteFile(chainPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Raw}), 0o600); err != nil {
		t.Fatalf("write chain: %v", err)
	}

	appraiser := &fakeAttestationAppraisal{result: affirmedResult()}
	withDeviceAppraisalServer(t, newAppraisalClient(appraiser), nil)

	if err := appraiseEKCertificateRemote(&cobra.Command{}, &bytes.Buffer{}, leaf.Raw, chainPath); err != nil {
		t.Fatalf("appraiseEKCertificateRemote() error = %v", err)
	}
	if len(appraiser.ekRequests) != 1 {
		t.Fatalf("AppraiseEKCertificate calls = %d, want 1", len(appraiser.ekRequests))
	}
	req := appraiser.ekRequests[0]

	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	for _, der := range req.IntermediatesDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("sent intermediate does not parse: %v", err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("leaf does not chain to the tenant root with the sent intermediates: %v", err)
	}
}

func TestAppraiseEKCertificateRemoteRefusesAnUnreadableChain(t *testing.T) {
	appraiser := &fakeAttestationAppraisal{result: affirmedResult()}
	withDeviceAppraisalServer(t, newAppraisalClient(appraiser), nil)

	missing := filepath.Join(t.TempDir(), "missing.pem")
	if err := appraiseEKCertificateRemote(&cobra.Command{}, &bytes.Buffer{}, []byte{0x30, 0x01}, missing); err == nil {
		t.Fatal("appraiseEKCertificateRemote() error = nil, want an error for an unreadable chain file")
	}
	if len(appraiser.ekRequests) != 0 {
		t.Fatalf("AppraiseEKCertificate calls = %d, want 0", len(appraiser.ekRequests))
	}
}
