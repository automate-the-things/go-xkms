package e2e

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// ekCertificateEKU is tcg-kp-EKCertificate, the extended key usage of an
// endorsement key certificate.
var ekCertificateEKU = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

// quotedName is the first quoted text of a comment.
var quotedName = regexp.MustCompile(`"([^"]+)"`)

// anchorName returns the name of the certificate that the comment above the
// one trust anchor of imx95-acme.yaml tells the operator to save there.
func anchorName(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("imx95-acme.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		CA struct {
			TCG struct {
				Anchors struct {
					Paths []yaml.Node `yaml:"external_root_paths"`
				} `yaml:"trust-anchors"`
			} `yaml:"tcg-config"`
		} `yaml:"ca"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	paths := file.CA.TCG.Anchors.Paths
	if len(paths) != 1 {
		t.Fatalf("the board section has %d trust anchors, want 1", len(paths))
	}
	name := quotedName.FindStringSubmatch(paths[0].HeadComment)
	if name == nil {
		t.Fatalf("the comment of the trust anchor names no certificate: %q", paths[0].HeadComment)
	}
	return name[1]
}

// below returns a CA called cn whose certificate the CA parent signed.
func (parent *testCA) below(t *testing.T, cn string) *testCA {
	t.Helper()
	key := newKey(t)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{ekCertificateEKU},
	}, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatalf("create CA %q: %v", cn, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA %q: %v", cn, err)
	}
	return &testCA{cert: cert, key: key}
}

// boardCAServer starts the CA of cfg with its keys in memory.
func boardCAServer(t *testing.T, cfg *ca.MultiIdentityCAConfig) *ca.CA {
	t.Helper()
	keys, err := xkmssdk.NewMemoryBackend()
	if err != nil {
		t.Fatal(err)
	}
	certs, err := xkmssdk.NewMemoryBackend()
	if err != nil {
		t.Fatal(err)
	}
	// The keys live in this test's memory only, so they carry no password.
	provider, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{KeyStorage: keys, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	backend, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{Backend: provider, CertStorage: certs})
	if err != nil {
		t.Fatal(err)
	}
	certStore, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.NewHierarchicalCA(&ca.MultiIdentityParams{
		Config:           cfg,
		KeyStore:         backend,
		CertStore:        certStore,
		BackendForStore:  func(string, types.StoreType) (xkms.Backend, error) { return backend, nil },
		RevocationStore:  xkmsstorage.NewMemory(),
		UnloggedIssuance: true,
		ObjectStore:      qrdbstorage.NewMemoryStorage(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	board, ok := server.(*ca.CA)
	if !ok {
		t.Fatalf("the CA is a %T", server)
	}
	return board
}

// TestBoardCASection_AnchorIsTheEndorsementCA proves the certificate the
// board's section tells the operator to save as the trust anchor makes the
// board's CA accept an endorsement key certificate of the endorsement CA, and
// refuse one the root signed: the root signs certificates of every kind.
func TestBoardCASection_AnchorIsTheEndorsementCA(t *testing.T) {
	cfg, err := config.Load(boardACMEConfig(t))
	if err != nil {
		t.Fatalf("config.Load with the board additions: %v", err)
	}
	root := newTestCA(t, cfg.CA.RootIdentity().Subject.CommonName)
	endorsement := root.below(t, cfg.CA.EndorsementIdentity().Subject.CommonName)

	// The operator saves the certificate the comment names.
	var saved *testCA
	for _, issuer := range []*testCA{root, endorsement} {
		if issuer.cert.Subject.CommonName == anchorName(t) {
			saved = issuer
		}
	}
	if saved == nil {
		t.Fatalf("the board has no CA called %q", anchorName(t))
	}
	anchor := filepath.Join(t.TempDir(), "anchor.pem")
	if err := os.WriteFile(anchor, pemCert(saved.cert.Raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.CA.TCGConfig.TrustAnchors.ExternalRootPaths = []string{anchor}
	board := boardCAServer(t, cfg.CA)

	// The CA checks the endorsement key certificate first. Past that check it
	// refuses this attestation key, which is none.
	check := func(issuer *testCA) error {
		leaf := issuer.issue(t, &x509.Certificate{
			Subject:            pkix.Name{CommonName: "endorsement key"},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{ekCertificateEKU},
		}, &newKey(t).PublicKey)
		chain := append(pemCert(leaf), pemCert(endorsement.cert.Raw)...)
		_, err := board.BeginAKActivation(context.Background(), &ca.CertificateRequest{}, []byte("no key"), chain)
		return err
	}
	if err := check(endorsement); err == nil || errors.Is(err, ca.ErrTCGEKCertUntrusted) || errors.Is(err, ca.ErrTCGInvalidEKCert) {
		t.Errorf("a certificate of the endorsement CA: %v, want it accepted and the attestation key refused", err)
	}
	if err := check(root); !errors.Is(err, ca.ErrTCGEKCertUntrusted) {
		t.Errorf("a certificate the root signed: %v, want %v", err, ca.ErrTCGEKCertUntrusted)
	}
}
