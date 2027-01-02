// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package client

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultChainOption(t *testing.T) {
	opt := DefaultChainOption()
	if opt == nil {
		t.Fatal("expected non-nil option")
	}
	if !opt.AllowFallback {
		t.Error("expected AllowFallback to be true")
	}
	if opt.PreferredChain != "" {
		t.Errorf("expected empty PreferredChain, got %q", opt.PreferredChain)
	}
}

func TestMatchesPreferredChain(t *testing.T) {
	tests := []struct {
		name          string
		chain         []*x509.Certificate
		preferredName string
		want          bool
	}{
		{
			name:          "empty chain",
			chain:         []*x509.Certificate{},
			preferredName: "Test Root",
			want:          false,
		},
		{
			name:          "empty preferred name",
			chain:         []*x509.Certificate{{Subject: pkix.Name{CommonName: "Test Root"}}},
			preferredName: "",
			want:          false,
		},
		{
			name: "matching common name",
			chain: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: "Leaf"}},
				{Subject: pkix.Name{CommonName: "Test Root"}},
			},
			preferredName: "Test Root",
			want:          true,
		},
		{
			name: "case insensitive match",
			chain: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: "Leaf"}},
				{Subject: pkix.Name{CommonName: "test root"}},
			},
			preferredName: "TEST ROOT",
			want:          true,
		},
		{
			name: "no match",
			chain: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: "Leaf"}},
				{Subject: pkix.Name{CommonName: "Other Root"}},
			},
			preferredName: "Test Root",
			want:          false,
		},
		{
			name: "matches issuer common name",
			chain: []*x509.Certificate{
				{Subject: pkix.Name{CommonName: "Leaf"}},
				{
					Subject: pkix.Name{CommonName: "Intermediate"},
					Issuer:  pkix.Name{CommonName: "Test Root"},
				},
			},
			preferredName: "Test Root",
			want:          true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := matchesPreferredChain(tt.chain, tt.preferredName)
			if got != tt.want {
				t.Errorf("matchesPreferredChain() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseLinkHeaders(t *testing.T) {
	tests := []struct {
		name    string
		headers []string
		want    []string
	}{
		{
			name:    "empty headers",
			headers: []string{},
			want:    nil,
		},
		{
			name:    "no alternate links",
			headers: []string{`<https://example.com>; rel="next"`},
			want:    nil,
		},
		{
			name:    "single alternate",
			headers: []string{`<https://example.com/alt1>; rel="alternate"`},
			want:    []string{"https://example.com/alt1"},
		},
		{
			name: "multiple alternates",
			headers: []string{
				`<https://example.com/alt1>; rel="alternate"`,
				`<https://example.com/alt2>; rel="alternate"`,
			},
			want: []string{"https://example.com/alt1", "https://example.com/alt2"},
		},
		{
			name:    "mixed headers",
			headers: []string{`<https://example.com/next>; rel="next"`, `<https://example.com/alt>; rel="alternate"`},
			want:    []string{"https://example.com/alt"},
		},
		{
			name:    "alternate without quotes",
			headers: []string{`<https://example.com/alt>; rel=alternate`},
			want:    []string{"https://example.com/alt"},
		},
		{
			name: "several links in one line",
			headers: []string{
				`<https://example.com/dir>;rel="index", <https://example.com/alt1>;rel="alternate",<https://example.com/alt2>; rel=alternate`,
			},
			want: []string{"https://example.com/alt1", "https://example.com/alt2"},
		},
		{
			name:    "separators inside a URL and a quoted string",
			headers: []string{`<https://example.com/a,b;c>; title="x, \"y\"; <z>"; rel="alternate", <https://example.com/alt>; rel="alternate"`},
			want:    []string{"https://example.com/a,b;c", "https://example.com/alt"},
		},
		{
			name:    "several relation types in one parameter",
			headers: []string{`<https://example.com/alt>; REL = "up Alternate"`},
			want:    []string{"https://example.com/alt"},
		},
		{
			name:    "only the first rel parameter counts",
			headers: []string{`<https://example.com/up>; rel="up"; rel="alternate"`},
			want:    nil,
		},
		{
			name:    "malformed targets",
			headers: []string{`https://example.com/a; rel="alternate", <>; rel="alternate"`, `<https://example.com/b; rel="alternate"`},
			want:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseLinkHeaders(tt.headers)
			if len(got) != len(tt.want) {
				t.Errorf("parseLinkHeaders() = %v, want %v", got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("parseLinkHeaders()[%d] = %v, want %v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestChainToInfo(t *testing.T) {
	t.Run("nil chain returns nil", func(t *testing.T) {
		got := chainToInfo(nil, "https://example.com")
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("empty chain returns nil", func(t *testing.T) {
		got := chainToInfo([]*x509.Certificate{}, "https://example.com")
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("valid chain", func(t *testing.T) {
		chain := []*x509.Certificate{
			{Subject: pkix.Name{CommonName: "Leaf"}},
			{Subject: pkix.Name{CommonName: "Intermediate"}, Issuer: pkix.Name{CommonName: "Root CA"}},
			{Subject: pkix.Name{CommonName: "Root CA"}, Issuer: pkix.Name{CommonName: "Root CA"}},
		}
		info := chainToInfo(chain, "https://example.com/cert")

		if info == nil {
			t.Fatal("expected non-nil info")
		}
		if info.ChainLength != 3 {
			t.Errorf("expected ChainLength = 3, got %d", info.ChainLength)
		}
		if info.RootName != "Root CA" {
			t.Errorf("expected RootName = 'Root CA', got %q", info.RootName)
		}
		if info.URL != "https://example.com/cert" {
			t.Errorf("expected URL = 'https://example.com/cert', got %q", info.URL)
		}
	})
}

func TestSelectChainByRootName(t *testing.T) {
	chains := []*ChainInfo{
		{RootName: "Root A", ChainLength: 3},
		{RootName: "Root B", ChainLength: 2},
		{RootName: "Root C", ChainLength: 4},
	}

	t.Run("empty root name", func(t *testing.T) {
		got := SelectChainByRootName(chains, "")
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("finds matching chain", func(t *testing.T) {
		got := SelectChainByRootName(chains, "Root B")
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.RootName != "Root B" {
			t.Errorf("expected RootName = 'Root B', got %q", got.RootName)
		}
	})

	t.Run("case insensitive", func(t *testing.T) {
		got := SelectChainByRootName(chains, "root a")
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.RootName != "Root A" {
			t.Errorf("expected RootName = 'Root A', got %q", got.RootName)
		}
	})

	t.Run("no match returns nil", func(t *testing.T) {
		got := SelectChainByRootName(chains, "Nonexistent")
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})
}

func TestSelectShortestChain(t *testing.T) {
	t.Run("empty slice", func(t *testing.T) {
		got := SelectShortestChain([]*ChainInfo{})
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("finds shortest", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A", ChainLength: 3},
			{RootName: "Root B", ChainLength: 2},
			{RootName: "Root C", ChainLength: 4},
		}
		got := SelectShortestChain(chains)
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.ChainLength != 2 {
			t.Errorf("expected ChainLength = 2, got %d", got.ChainLength)
		}
	})

	t.Run("single chain", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A", ChainLength: 3},
		}
		got := SelectShortestChain(chains)
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.ChainLength != 3 {
			t.Errorf("expected ChainLength = 3, got %d", got.ChainLength)
		}
	})
}

func TestSelectLongestChain(t *testing.T) {
	t.Run("empty slice", func(t *testing.T) {
		got := SelectLongestChain([]*ChainInfo{})
		if got != nil {
			t.Errorf("expected nil, got %v", got)
		}
	})

	t.Run("finds longest", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A", ChainLength: 3},
			{RootName: "Root B", ChainLength: 2},
			{RootName: "Root C", ChainLength: 4},
		}
		got := SelectLongestChain(chains)
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.ChainLength != 4 {
			t.Errorf("expected ChainLength = 4, got %d", got.ChainLength)
		}
	})

	t.Run("single chain", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A", ChainLength: 3},
		}
		got := SelectLongestChain(chains)
		if got == nil {
			t.Fatal("expected non-nil chain")
		}
		if got.ChainLength != 3 {
			t.Errorf("expected ChainLength = 3, got %d", got.ChainLength)
		}
	})
}

func TestParseCertificateChain(t *testing.T) {
	t.Run("invalid PEM data", func(t *testing.T) {
		_, err := parseCertificateChain([]byte("not PEM data"))
		if err == nil {
			t.Error("expected error for invalid PEM")
		}
	})

	t.Run("empty data", func(t *testing.T) {
		_, err := parseCertificateChain([]byte{})
		if err == nil {
			t.Error("expected error for empty data")
		}
	})

	t.Run("valid PEM certificate", func(t *testing.T) {
		// Create a test certificate
		cert := createChainTestCert(t)

		// Encode to PEM
		pemData := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})

		// Parse it back
		certs, err := parseCertificateChain(pemData)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 1 {
			t.Errorf("expected 1 certificate, got %d", len(certs))
		}
		if certs[0].Subject.CommonName != cert.Subject.CommonName {
			t.Errorf("expected CN %q, got %q", cert.Subject.CommonName, certs[0].Subject.CommonName)
		}
	})

	t.Run("multiple PEM certificates", func(t *testing.T) {
		cert1 := createChainTestCert(t)
		cert2 := createChainTestCert(t)

		pemData := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert1.Raw,
		})
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert2.Raw,
		})...)

		certs, err := parseCertificateChain(pemData)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 2 {
			t.Errorf("expected 2 certificates, got %d", len(certs))
		}
	})

	t.Run("PEM with non-certificate blocks", func(t *testing.T) {
		cert := createChainTestCert(t)

		// Include a private key block (should be ignored)
		pemData := pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: []byte("fake key data"),
		})
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})...)

		certs, err := parseCertificateChain(pemData)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 1 {
			t.Errorf("expected 1 certificate, got %d", len(certs))
		}
	})

	t.Run("invalid certificate in PEM", func(t *testing.T) {
		pemData := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: []byte("not a valid DER certificate"),
		})

		_, err := parseCertificateChain(pemData)
		if err == nil {
			t.Error("expected error for invalid certificate")
		}
	})
}

// createChainTestCert creates a self-signed test certificate for chain tests
func createChainTestCert(t *testing.T) *x509.Certificate {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "Test Certificate",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}

// =============================================================================
// Chain Selection Helper Tests (chain.go)
// =============================================================================

func TestChainHelperFunctions_Coverage90(t *testing.T) {
	// Create test certificates
	leaf := createCov90TestCert(t, "Leaf")
	root := createCov90TestCert(t, "ISRG Root X1")
	chain := []*x509.Certificate{leaf, root}

	t.Run("chainToInfo with empty chain", func(t *testing.T) {
		info := chainToInfo(nil, "url")
		if info != nil {
			t.Error("expected nil for empty chain")
		}
	})

	t.Run("chainToInfo with valid chain", func(t *testing.T) {
		info := chainToInfo(chain, "https://example.com/cert")
		if info == nil {
			t.Fatal("expected non-nil info")
		}
		if info.ChainLength != 2 {
			t.Errorf("expected chain length 2, got %d", info.ChainLength)
		}
		if info.RootName != "ISRG Root X1" {
			t.Errorf("expected root name 'ISRG Root X1', got %q", info.RootName)
		}
	})

	t.Run("matchesPreferredChain empty chain", func(t *testing.T) {
		if matchesPreferredChain(nil, "test") {
			t.Error("expected false for empty chain")
		}
	})

	t.Run("matchesPreferredChain empty name", func(t *testing.T) {
		if matchesPreferredChain(chain, "") {
			t.Error("expected false for empty name")
		}
	})

	t.Run("matchesPreferredChain matching name", func(t *testing.T) {
		if !matchesPreferredChain(chain, "ISRG Root X1") {
			t.Error("expected true for matching root name")
		}
	})

	t.Run("matchesPreferredChain case insensitive", func(t *testing.T) {
		if !matchesPreferredChain(chain, "isrg root x1") {
			t.Error("expected true for case-insensitive match")
		}
	})

	t.Run("matchesPreferredChain no match", func(t *testing.T) {
		if matchesPreferredChain(chain, "Other Root") {
			t.Error("expected false for non-matching name")
		}
	})

	t.Run("parseLinkHeaders empty", func(t *testing.T) {
		result := parseLinkHeaders(nil)
		if len(result) != 0 {
			t.Error("expected empty result for nil headers")
		}
	})

	t.Run("parseLinkHeaders with alternate", func(t *testing.T) {
		headers := []string{
			`<https://example.com/alt1>; rel="alternate"`,
			`<https://example.com/alt2>; rel=alternate`,
		}
		result := parseLinkHeaders(headers)
		if len(result) != 2 {
			t.Errorf("expected 2 alternate URLs, got %d", len(result))
		}
	})

	t.Run("parseLinkHeaders without alternate", func(t *testing.T) {
		headers := []string{`<https://example.com/other>; rel="other"`}
		result := parseLinkHeaders(headers)
		if len(result) != 0 {
			t.Errorf("expected 0 alternate URLs, got %d", len(result))
		}
	})

	t.Run("parseLinkHeaders single part", func(t *testing.T) {
		headers := []string{`<https://example.com/norel>`}
		result := parseLinkHeaders(headers)
		if len(result) != 0 {
			t.Errorf("expected 0 alternate URLs, got %d", len(result))
		}
	})

	t.Run("parseCertificateChain valid PEM", func(t *testing.T) {
		pemData := cov90CertsToPEM(chain)
		certs, err := parseCertificateChain(pemData)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(certs) != 2 {
			t.Errorf("expected 2 certs, got %d", len(certs))
		}
	})

	t.Run("parseCertificateChain no certs", func(t *testing.T) {
		_, err := parseCertificateChain([]byte("not a cert"))
		if err == nil {
			t.Error("expected error for invalid data")
		}
	})

	t.Run("parseCertificateChain invalid cert in PEM", func(t *testing.T) {
		invalidPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: []byte("invalid"),
		})
		_, err := parseCertificateChain(invalidPEM)
		if err == nil {
			t.Error("expected error for invalid certificate in PEM")
		}
	})

	t.Run("SelectChainByRootName empty name", func(t *testing.T) {
		chains := []*ChainInfo{{RootName: "Test"}}
		result := SelectChainByRootName(chains, "")
		if result != nil {
			t.Error("expected nil for empty name")
		}
	})

	t.Run("SelectChainByRootName match", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A"},
			{RootName: "Root B"},
		}
		result := SelectChainByRootName(chains, "Root B")
		if result == nil || result.RootName != "Root B" {
			t.Error("expected to find Root B")
		}
	})

	t.Run("SelectChainByRootName no match", func(t *testing.T) {
		chains := []*ChainInfo{
			{RootName: "Root A"},
			{RootName: "Root B"},
		}
		result := SelectChainByRootName(chains, "Root C")
		if result != nil {
			t.Error("expected nil for no match")
		}
	})

	t.Run("SelectShortestChain empty", func(t *testing.T) {
		result := SelectShortestChain(nil)
		if result != nil {
			t.Error("expected nil for empty chains")
		}
	})

	t.Run("SelectShortestChain selects shortest", func(t *testing.T) {
		chains := []*ChainInfo{
			{ChainLength: 3, RootName: "Long"},
			{ChainLength: 1, RootName: "Short"},
			{ChainLength: 2, RootName: "Medium"},
		}
		result := SelectShortestChain(chains)
		if result == nil || result.RootName != "Short" {
			t.Error("expected to find shortest chain")
		}
	})

	t.Run("SelectLongestChain empty", func(t *testing.T) {
		result := SelectLongestChain(nil)
		if result != nil {
			t.Error("expected nil for empty chains")
		}
	})

	t.Run("SelectLongestChain selects longest", func(t *testing.T) {
		chains := []*ChainInfo{
			{ChainLength: 1, RootName: "Short"},
			{ChainLength: 3, RootName: "Long"},
			{ChainLength: 2, RootName: "Medium"},
		}
		result := SelectLongestChain(chains)
		if result == nil || result.RootName != "Long" {
			t.Error("expected to find longest chain")
		}
	})

	t.Run("DefaultChainOption returns defaults", func(t *testing.T) {
		opt := DefaultChainOption()
		if opt == nil {
			t.Fatal("expected non-nil option")
		}
		if !opt.AllowFallback {
			t.Error("expected AllowFallback to be true")
		}
		if opt.PreferredChain != "" {
			t.Error("expected empty PreferredChain")
		}
	})
}

func cov90CertsToPEM(certs []*x509.Certificate) []byte {
	var pemData []byte
	for _, cert := range certs {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: cert.Raw,
		})...)
	}
	return pemData
}

// Test PEM certificate chain with multiple certs
func TestParseCertificateChain_MultipleCerts(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Create leaf certificate
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Leaf"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTemplate, leafTemplate, &key.PublicKey, key)

	// Create intermediate certificate
	intTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Intermediate"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	intDER, _ := x509.CreateCertificate(rand.Reader, intTemplate, intTemplate, &key.PublicKey, key)

	// Combine into chain
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intDER})...)

	certs, err := parseCertificateChain(chainPEM)
	require.NoError(t, err)
	assert.Len(t, certs, 2)
	assert.Equal(t, "Leaf", certs[0].Subject.CommonName)
	assert.Equal(t, "Intermediate", certs[1].Subject.CommonName)
}
