package bootstrap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
)

func newSPKIPinTestCert(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestPinTLSConfig_KeepsClientCertificate(t *testing.T) {
	cert, key := newSPKIPinTestCert(t)
	pin := spkipin.ComputeSPKIPin(cert)
	clientCert := tls.Certificate{Certificate: [][]byte{cert.Raw}, PrivateKey: key}
	orig := &tls.Config{Certificates: []tls.Certificate{clientCert}, NextProtos: []string{"h3"}}

	cfg := PinTLSConfig(orig, pin)
	if len(cfg.Certificates) != 1 {
		t.Fatalf("Certificates = %d, want 1", len(cfg.Certificates))
	}
	if len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "h3" {
		t.Errorf("NextProtos = %v, want [h3]", cfg.NextProtos)
	}
	if !cfg.InsecureSkipVerify || !cfg.SessionTicketsDisabled {
		t.Errorf("InsecureSkipVerify=%v SessionTicketsDisabled=%v, want both true", cfg.InsecureSkipVerify, cfg.SessionTicketsDisabled)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion = %x, want TLS 1.3", cfg.MinVersion)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Errorf("VerifyConnection: %v", err)
	}
	if orig.InsecureSkipVerify || orig.VerifyConnection != nil || orig.MinVersion != 0 || orig.SessionTicketsDisabled {
		t.Errorf("PinTLSConfig mutated its input config")
	}
}

func TestPinTLSConfig_WithRootCAsKeepsChainValidation(t *testing.T) {
	cert, _ := newSPKIPinTestCert(t)
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	cfg := PinTLSConfig(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}, spkipin.ComputeSPKIPin(cert))
	if cfg.InsecureSkipVerify {
		t.Errorf("InsecureSkipVerify = true with RootCAs set")
	}
	if cfg.RootCAs != pool {
		t.Errorf("RootCAs not kept")
	}
	if cfg.VerifyConnection == nil {
		t.Errorf("VerifyConnection not set")
	}
}

func TestPinTLSConfig_NilConfig(t *testing.T) {
	cert, _ := newSPKIPinTestCert(t)
	cfg := PinTLSConfig(nil, spkipin.ComputeSPKIPin(cert))
	if cfg == nil {
		t.Fatal("nil config")
	}
	if !cfg.InsecureSkipVerify || !cfg.SessionTicketsDisabled || cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("nil cfg: InsecureSkipVerify=%v SessionTicketsDisabled=%v MinVersion=%x", cfg.InsecureSkipVerify, cfg.SessionTicketsDisabled, cfg.MinVersion)
	}
	if err := cfg.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}); err != nil {
		t.Errorf("VerifyConnection: %v", err)
	}
}

func TestSPKIPinVerifyConnection(t *testing.T) {
	leaf, _ := newSPKIPinTestCert(t)
	other, _ := newSPKIPinTestCert(t)
	verify := SPKIPinVerifyConnection(spkipin.ComputeSPKIPin(leaf))

	if err := verify(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, other}}); err != nil {
		t.Errorf("leaf pin rejected: %v", err)
	}

	// A pin that matches only the second certificate must be rejected: the
	// leaf alone is pinned.
	verifyOther := SPKIPinVerifyConnection(spkipin.ComputeSPKIPin(other))
	err := verifyOther(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, other}})
	if !errors.Is(err, spkipin.ErrSPKIPinMismatch) {
		t.Errorf("second-cert pin: err = %v, want ErrSPKIPinMismatch", err)
	}

	if err := verify(tls.ConnectionState{}); !errors.Is(err, spkipin.ErrNoCertificates) {
		t.Errorf("no certs: err = %v, want ErrNoCertificates", err)
	}
}

// TestSPKIPinVerifyConnection_UpstreamContract pins the go-truststrap
// spkipin.VerifySPKIPin contract that pinned bootstrap connections rely on:
// an empty pin never authenticates, the hex pin compares case-insensitively,
// and a malformed or foreign pin is a mismatch.
func TestSPKIPinVerifyConnection_UpstreamContract(t *testing.T) {
	leaf, _ := newSPKIPinTestCert(t)
	other, _ := newSPKIPinTestCert(t)
	pin := spkipin.ComputeSPKIPin(leaf)
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}

	if len(pin) != 64 {
		t.Fatalf("pin length = %d, want 64 hex characters (SHA-256)", len(pin))
	}
	if err := SPKIPinVerifyConnection("")(cs); !errors.Is(err, spkipin.ErrNoPinConfigured) {
		t.Errorf("empty pin: err = %v, want ErrNoPinConfigured", err)
	}
	if err := SPKIPinVerifyConnection(strings.ToUpper(pin))(cs); err != nil {
		t.Errorf("upper-case pin rejected: %v", err)
	}
	for name, bad := range map[string]string{
		"truncated": pin[:63],
		"extended":  pin + "0",
		"foreign":   spkipin.ComputeSPKIPin(other),
		"not hex":   strings.Repeat("z", 64),
	} {
		if err := SPKIPinVerifyConnection(bad)(cs); !errors.Is(err, spkipin.ErrSPKIPinMismatch) {
			t.Errorf("%s pin: err = %v, want ErrSPKIPinMismatch", name, err)
		}
	}
}

// TestPinTLSConfig_Handshake drives a real TLS 1.3 handshake: the pinned
// client config accepts only the server whose leaf SPKI matches the pin.
func TestPinTLSConfig_Handshake(t *testing.T) {
	cert, key := newSPKIPinTestCert(t)
	other, _ := newSPKIPinTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()

	dial := func(pin string) error {
		conn, err := tls.Dial("tcp", ln.Addr().String(), PinTLSConfig(nil, pin))
		if err != nil {
			return err
		}
		return conn.Close()
	}
	if err := dial(spkipin.ComputeSPKIPin(cert)); err != nil {
		t.Errorf("matching pin: handshake failed: %v", err)
	}
	if err := dial(spkipin.ComputeSPKIPin(other)); !errors.Is(err, spkipin.ErrSPKIPinMismatch) {
		t.Errorf("foreign pin: err = %v, want ErrSPKIPinMismatch", err)
	}
	if err := dial(""); !errors.Is(err, spkipin.ErrNoPinConfigured) {
		t.Errorf("empty pin: err = %v, want ErrNoPinConfigured", err)
	}
}
