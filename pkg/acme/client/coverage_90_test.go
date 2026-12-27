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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/ocsp"
)

// =============================================================================
// encodePrivateKeyPEM Tests (types.go)
// =============================================================================

func TestEncodePrivateKeyPEM_Coverage90(t *testing.T) {
	t.Run("RSA key", func(t *testing.T) {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("RSA PRIVATE KEY")) {
			t.Error("expected RSA PRIVATE KEY block")
		}
	})

	t.Run("ECDSA key", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("EC PRIVATE KEY")) {
			t.Error("expected EC PRIVATE KEY block")
		}
	})

	t.Run("Ed25519 key", func(t *testing.T) {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		pemBytes, err := encodePrivateKeyPEM(key)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !bytes.Contains(pemBytes, []byte("PRIVATE KEY")) {
			t.Error("expected PRIVATE KEY block")
		}
	})

	t.Run("unsupported key type", func(t *testing.T) {
		_, err := encodePrivateKeyPEM("not a key")
		if !errors.Is(err, ErrUnsupportedKeyType) {
			t.Errorf("expected ErrUnsupportedKeyType, got %v", err)
		}
	})
}

// =============================================================================
// OCSP Tests (ocsp.go)
// =============================================================================

func TestOCSPResponse_Methods_Coverage90(t *testing.T) {
	t.Run("IsGood", func(t *testing.T) {
		resp := &OCSPResponse{
			Response: &ocsp.Response{Status: ocsp.Good},
		}
		if !resp.IsGood() {
			t.Error("expected IsGood to return true")
		}

		// Test nil cases
		if (&OCSPResponse{}).IsGood() {
			t.Error("expected IsGood to return false for nil response")
		}
		if (*OCSPResponse)(nil).IsGood() {
			t.Error("expected IsGood to return false for nil")
		}
	})

	t.Run("IsRevoked", func(t *testing.T) {
		resp := &OCSPResponse{
			Response: &ocsp.Response{Status: ocsp.Revoked},
		}
		if !resp.IsRevoked() {
			t.Error("expected IsRevoked to return true")
		}
	})

	t.Run("IsUnknown", func(t *testing.T) {
		resp := &OCSPResponse{
			Response: &ocsp.Response{Status: ocsp.Unknown},
		}
		if !resp.IsUnknown() {
			t.Error("expected IsUnknown to return true")
		}
	})

	t.Run("IsStale", func(t *testing.T) {
		// Stale response
		resp := &OCSPResponse{
			Response:   &ocsp.Response{},
			NextUpdate: time.Now().Add(-1 * time.Hour),
		}
		if !resp.IsStale() {
			t.Error("expected IsStale to return true for expired")
		}

		// Fresh response
		resp.NextUpdate = time.Now().Add(1 * time.Hour)
		if resp.IsStale() {
			t.Error("expected IsStale to return false for fresh")
		}

		// Nil cases
		if !(&OCSPResponse{}).IsStale() {
			t.Error("expected IsStale to return true for nil response")
		}
		if !(*OCSPResponse)(nil).IsStale() {
			t.Error("expected IsStale to return true for nil")
		}
	})

	t.Run("ShouldRefresh", func(t *testing.T) {
		now := time.Now()
		// Just created, shouldn't refresh
		resp := &OCSPResponse{
			Response:   &ocsp.Response{},
			ThisUpdate: now,
			NextUpdate: now.Add(1 * time.Hour),
		}
		if resp.ShouldRefresh() {
			t.Error("expected ShouldRefresh to return false for fresh")
		}

		// Past half-life, should refresh
		resp.ThisUpdate = now.Add(-2 * time.Hour)
		resp.NextUpdate = now.Add(-1 * time.Hour)
		if !resp.ShouldRefresh() {
			t.Error("expected ShouldRefresh to return true past half-life")
		}

		// Nil cases
		if !(&OCSPResponse{}).ShouldRefresh() {
			t.Error("expected ShouldRefresh to return true for nil response")
		}
	})
}

func TestHasMustStaple_Coverage90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		if HasMustStaple(nil) {
			t.Error("expected false for nil certificate")
		}
	})

	t.Run("certificate without must-staple", func(t *testing.T) {
		cert := createCov90TestCert(t, "No Must-Staple")
		if HasMustStaple(cert) {
			t.Error("expected false for certificate without must-staple")
		}
	})

	t.Run("certificate with must-staple", func(t *testing.T) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "Must-Staple Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			ExtraExtensions: []pkix.Extension{
				{
					Id:       MustStapleOID,
					Critical: false,
					Value:    []byte{0x30, 0x03, 0x02, 0x01, 0x05}, // TLS feature extension: status_request
				},
			},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		cert, _ := x509.ParseCertificate(certDER)
		if !HasMustStaple(cert) {
			t.Error("expected true for certificate with must-staple")
		}
	})
}

func TestGetOCSPErrors_Coverage90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		_, err := GetOCSP(context.Background(), nil, nil, "", nil)
		if !errors.Is(err, ErrInvalidCertificate) {
			t.Errorf("expected ErrInvalidCertificate, got %v", err)
		}
	})

	t.Run("nil issuer", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		_, err := GetOCSP(context.Background(), cert, nil, "", nil)
		if !errors.Is(err, ErrOCSPNoIssuer) {
			t.Errorf("expected ErrOCSPNoIssuer, got %v", err)
		}
	})

	t.Run("no OCSP responder", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		issuer := createCov90TestCert(t, "Issuer")
		_, err := GetOCSP(context.Background(), cert, issuer, "", nil)
		if !errors.Is(err, ErrOCSPNoResponder) {
			t.Errorf("expected ErrOCSPNoResponder, got %v", err)
		}
	})
}

func TestCheckOCSP_Client90(t *testing.T) {
	t.Run("nil certificate", func(t *testing.T) {
		err := CheckOCSP(context.Background(), nil, nil)
		if !errors.Is(err, ErrInvalidCertificate) {
			t.Errorf("expected ErrInvalidCertificate, got %v", err)
		}
	})

	t.Run("nil issuer", func(t *testing.T) {
		cert := createCov90TestCert(t, "Test")
		err := CheckOCSP(context.Background(), cert, nil)
		if !errors.Is(err, ErrOCSPNoIssuer) {
			t.Errorf("expected ErrOCSPNoIssuer, got %v", err)
		}
	})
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

// =============================================================================
// DNS Solver Tests (dns_solver.go)
// =============================================================================

func TestComputeDNS01ChallengeValue_Coverage90(t *testing.T) {
	keyAuth := "token.thumbprint"
	result := ComputeDNS01ChallengeValue(keyAuth)
	if result == "" {
		t.Error("expected non-empty challenge value")
	}
	// Should be base64url encoded without padding
	if strings.Contains(result, "=") {
		t.Error("expected no padding in base64url encoding")
	}
}

func TestBuildACMEChallengeFQDN_Coverage90(t *testing.T) {
	tests := []struct {
		domain   string
		expected string
	}{
		{"example.com", "_acme-challenge.example.com."},
		{"example.com.", "_acme-challenge.example.com."},
		{"sub.example.com", "_acme-challenge.sub.example.com."},
	}

	for _, tc := range tests {
		t.Run(tc.domain, func(t *testing.T) {
			result := buildACMEChallengeFQDN(tc.domain)
			if result != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, result)
			}
		})
	}
}

func TestBuildRecordKey_Coverage90(t *testing.T) {
	key := buildRecordKey("example.com", "token123")
	expected := "example.com:token123"
	if key != expected {
		t.Errorf("expected %q, got %q", expected, key)
	}
}

func TestPreCheckDNSSolverDelegation_Coverage90(t *testing.T) {
	solver := &DNSSolver{}
	wrapped := WrapPreCheck(solver, nil)

	t.Run("Type returns underlying type", func(t *testing.T) {
		if wrapped.Type() != ChallengeTypeDNS01.String() {
			t.Errorf("expected dns-01, got %s", wrapped.Type())
		}
	})

	t.Run("IsClosed returns underlying state", func(t *testing.T) {
		if wrapped.IsClosed() {
			t.Error("expected not closed")
		}
	})

	t.Run("ActiveRecordCount returns underlying count", func(t *testing.T) {
		if wrapped.ActiveRecordCount() != 0 {
			t.Error("expected 0 active records")
		}
	})

	t.Run("Close delegates to underlying solver", func(t *testing.T) {
		if err := wrapped.Close(); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if !wrapped.IsClosed() {
			t.Error("expected closed after Close()")
		}
	})
}

func TestCheckDNSFunctions_Coverage90(t *testing.T) {
	t.Run("CheckDNSFromAuthoritative returns function", func(t *testing.T) {
		fn := CheckDNSFromAuthoritative()
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})

	t.Run("CheckDNSFromPublic returns function", func(t *testing.T) {
		fn := CheckDNSFromPublic()
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})

	t.Run("CheckDNSFromNameservers returns function", func(t *testing.T) {
		fn := CheckDNSFromNameservers([]string{"8.8.8.8:53"})
		if fn == nil {
			t.Error("expected non-nil function")
		}
	})
}

func TestDefaultPreCheckOption_Client90(t *testing.T) {
	opt := DefaultPreCheckOption()
	if opt == nil {
		t.Fatal("expected non-nil option")
	}
	if opt.Timeout <= 0 {
		t.Error("expected positive timeout")
	}
	if opt.Interval <= 0 {
		t.Error("expected positive interval")
	}
	if opt.AllowFailure {
		t.Error("expected AllowFailure to be false")
	}
}

func TestWrapPreCheck_Client90(t *testing.T) {
	solver := &DNSSolver{}

	t.Run("with nil option uses defaults", func(t *testing.T) {
		wrapped := WrapPreCheck(solver, nil)
		if wrapped == nil {
			t.Fatal("expected non-nil wrapped solver")
		}
	})

	t.Run("with custom option", func(t *testing.T) {
		opt := &PreCheckOption{
			Timeout:  5 * time.Second,
			Interval: 1 * time.Second,
		}
		wrapped := WrapPreCheck(solver, opt)
		if wrapped == nil {
			t.Fatal("expected non-nil wrapped solver")
		}
	})

	t.Run("with zero timeout uses default", func(t *testing.T) {
		opt := &PreCheckOption{
			Timeout:  0,
			Interval: 1 * time.Second,
		}
		wrapped := WrapPreCheck(solver, opt)
		if wrapped == nil {
			t.Fatal("expected non-nil wrapped solver")
		}
	})

	t.Run("with zero interval uses default", func(t *testing.T) {
		opt := &PreCheckOption{
			Timeout:  5 * time.Second,
			Interval: 0,
		}
		wrapped := WrapPreCheck(solver, opt)
		if wrapped == nil {
			t.Fatal("expected non-nil wrapped solver")
		}
	})
}

// =============================================================================
// Resolver Tests (resolver.go)
// =============================================================================

func TestChallengeResolver_SetPreferencesWhenClosed_Coverage90(t *testing.T) {
	resolver := NewChallengeResolver()
	_ = resolver.Close()

	// Should not panic or error, just do nothing
	resolver.SetPreferences("dns-01", "http-01")

	// Verify preferences weren't set
	prefs := resolver.GetPreferences()
	if len(prefs) != 0 {
		t.Error("expected empty preferences after setting when closed")
	}
}

func TestChallengeResolver_SolveWithCleanup_Coverage90(t *testing.T) {
	t.Run("returns error when solve fails", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(&cov90MockChallengeSolver{
			solveErr: errors.New("solve failed"),
		})

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "test-01", Status: "pending"},
			},
		}

		err := resolver.SolveWithCleanup(
			context.Background(),
			authz,
			"keyAuth",
			func(ctx context.Context, c *acme.Challenge) error { return nil },
		)
		if err == nil {
			t.Error("expected error when solve fails")
		}
	})
}

// =============================================================================
// ACMEError Tests (errors.go)
// =============================================================================

func TestACMEError_ShortType_Coverage90(t *testing.T) {
	err := &ACMEError{
		Type: ErrTypeBadNonce,
	}
	short := err.ShortType()
	if short != "badNonce" {
		t.Errorf("expected 'badNonce', got %q", short)
	}
}

func TestACMEError_Is_Coverage90(t *testing.T) {
	err1 := &ACMEError{Type: ErrTypeBadNonce}
	err2 := &ACMEError{Type: ErrTypeBadNonce}
	err3 := &ACMEError{Type: ErrTypeBadCSR}

	if !err1.Is(err2) {
		t.Error("expected Is to return true for same type")
	}
	if err1.Is(err3) {
		t.Error("expected Is to return false for different type")
	}
	if err1.Is(errors.New("other")) {
		t.Error("expected Is to return false for non-ACMEError")
	}
}

func TestACMEError_IsRetryable_Coverage90(t *testing.T) {
	retryableTypes := []string{
		ErrTypeBadNonce,
		ErrTypeConnection,
		ErrTypeDNS,
		ErrTypeServerInternal,
		ErrTypeRateLimited,
	}
	for _, errType := range retryableTypes {
		err := &ACMEError{Type: errType}
		if !err.IsRetryable() {
			t.Errorf("expected %s to be retryable", errType)
		}
	}

	nonRetryable := &ACMEError{Type: ErrTypeBadCSR}
	if nonRetryable.IsRetryable() {
		t.Error("expected BadCSR to not be retryable")
	}
}

// =============================================================================
// Type String Methods
// =============================================================================

func TestTypeStringMethods_Coverage90(t *testing.T) {
	t.Run("AuthorizationType.String", func(t *testing.T) {
		at := AuthzTypeDNS
		if at.String() != "dns" {
			t.Errorf("expected 'dns', got %q", at.String())
		}
	})

	t.Run("ChallengeType.String", func(t *testing.T) {
		ct := ChallengeTypeHTTP01
		if ct.String() != "http-01" {
			t.Errorf("expected 'http-01', got %q", ct.String())
		}
	})

	t.Run("AccountStatus.String", func(t *testing.T) {
		as := AccountStatusValid
		if as.String() != "valid" {
			t.Errorf("expected 'valid', got %q", as.String())
		}
	})

	t.Run("OrderStatus.String", func(t *testing.T) {
		os := OrderStatusPending
		if os.String() != "pending" {
			t.Errorf("expected 'pending', got %q", os.String())
		}
	})
}

// =============================================================================
// CertificateRequest Validation
// =============================================================================

func TestCertificateRequestValidate_Coverage90(t *testing.T) {
	t.Run("missing AuthzType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzType) {
			t.Errorf("expected ErrMissingAuthzType, got %v", err)
		}
	})

	t.Run("missing AuthzValue", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingAuthzValue) {
			t.Errorf("expected ErrMissingAuthzValue, got %v", err)
		}
	})

	t.Run("missing ChallengeType", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:  "dns",
			AuthzValue: "example.com",
			CSR:        []byte("csr"),
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingChallengeType) {
			t.Errorf("expected ErrMissingChallengeType, got %v", err)
		}
	})

	t.Run("missing CSR", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
		}
		err := req.Validate()
		if !errors.Is(err, ErrMissingCSR) {
			t.Errorf("expected ErrMissingCSR, got %v", err)
		}
	})

	t.Run("valid request", func(t *testing.T) {
		req := &CertificateRequest{
			AuthzType:     "dns",
			AuthzValue:    "example.com",
			ChallengeType: "http-01",
			CSR:           []byte("csr"),
		}
		err := req.Validate()
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})
}

// =============================================================================
// Client Operations Tests (client.go) - ListOrders, GetOrder, etc.
// =============================================================================

func TestClient_ListOrders_Client90(t *testing.T) {
	// Create a mock server that simulates an ACME server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/orders" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(ordersListResponse{
				Orders: []string{
					"https://example.com/order/1",
					"https://example.com/order/2",
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	t.Run("fetches orders from URL", func(t *testing.T) {
		// Test fetchOrdersList directly
		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		orders, err := client.fetchOrdersList(context.Background(), server.URL+"/orders")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(orders) != 2 {
			t.Errorf("expected 2 orders, got %d", len(orders))
		}
	})
}

func TestClient_fetchOrdersList_Client90(t *testing.T) {
	t.Run("request creation error", func(t *testing.T) {
		client := &Client{
			httpClient: http.DefaultClient,
			logger:     slog.Default(),
		}

		// Use invalid URL to trigger request creation error
		_, err := client.fetchOrdersList(context.Background(), "://invalid-url")
		if err == nil {
			t.Error("expected error for invalid URL")
		}
	})

	t.Run("server error status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("server error"))
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for server error")
		}
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.ConnectionFailure {
			t.Errorf("expected caerrors.ConnectionFailure, got %v", err)
		}
	})

	t.Run("invalid JSON response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte("not valid json"))
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for invalid JSON")
		}
	})

	t.Run("server error status with unreadable body", func(t *testing.T) {
		// Declaring a larger Content-Length than actually written causes
		// io.ReadAll(resp.Body) to fail with an unexpected EOF once the
		// server closes the connection, without any permission tricks.
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "1000")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("short"))
		}))
		defer server.Close()

		var logBuf bytes.Buffer
		client := &Client{
			httpClient: server.Client(),
			logger:     slog.New(slog.NewTextHandler(&logBuf, nil)),
		}

		_, err := client.fetchOrdersList(context.Background(), server.URL)
		if err == nil {
			t.Fatal("expected error for server error")
		}
		var caErr *caerrors.TrustedCAError
		if !errors.As(err, &caErr) || caErr.Type != caerrors.ConnectionFailure {
			t.Errorf("expected caerrors.ConnectionFailure, got %v", err)
		}
		// The failure to read the diagnostic body is itself reported, not
		// silently dropped.
		if !strings.Contains(logBuf.String(), "bodyReadError") {
			t.Errorf("expected bodyReadError to be logged, got: %s", logBuf.String())
		}
	})
}

func TestClient_GetOrder_Client90(t *testing.T) {
	t.Run("empty order URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		_, err := client.GetOrder(context.Background(), "")
		if !errors.Is(err, ErrInvalidOrderURL) {
			t.Errorf("expected ErrInvalidOrderURL, got %v", err)
		}
	})
}

func TestClient_DeactivateAuthorization_Client90(t *testing.T) {
	t.Run("empty authorization URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		err := client.DeactivateAuthorization(context.Background(), "")
		if !errors.Is(err, ErrInvalidAuthorizationURL) {
			t.Errorf("expected ErrInvalidAuthorizationURL, got %v", err)
		}
	})
}

func TestClient_GetAuthorization_Client90(t *testing.T) {
	t.Run("empty authorization URL", func(t *testing.T) {
		client := &Client{
			logger: slog.Default(),
		}
		_, err := client.GetAuthorization(context.Background(), "")
		if !errors.Is(err, ErrInvalidAuthorizationURL) {
			t.Errorf("expected ErrInvalidAuthorizationURL, got %v", err)
		}
	})
}

// =============================================================================
// Chain Fetch Tests (chain.go)
// =============================================================================

func TestClient_FetchChainFromURL_Client90(t *testing.T) {
	cert := createCov90TestCert(t, "Test")
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	t.Run("successful fetch", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			w.Write(pemData)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		chain, err := client.fetchChainFromURL(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chain) != 1 {
			t.Errorf("expected 1 cert, got %d", len(chain))
		}
	})

	t.Run("server error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchChainFromURL(context.Background(), server.URL)
		if err == nil {
			t.Error("expected error for server error")
		}
	})

	t.Run("invalid URL", func(t *testing.T) {
		client := &Client{
			httpClient: http.DefaultClient,
			logger:     slog.Default(),
		}

		_, err := client.fetchChainFromURL(context.Background(), "://invalid")
		if err == nil {
			t.Error("expected error for invalid URL")
		}
	})
}

func TestClient_FetchAlternateChains_Client90(t *testing.T) {
	cert := createCov90TestCert(t, "Alt Cert")
	pemData := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	t.Run("no alternate chains", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// No Link headers
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		_, err := client.fetchAlternateChains(context.Background(), server.URL)
		if !errors.Is(err, ErrNoAlternateChains) {
			t.Errorf("expected ErrNoAlternateChains, got %v", err)
		}
	})

	t.Run("with alternate chains", func(t *testing.T) {
		altServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(pemData)
		}))
		defer altServer.Close()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Link", `<`+altServer.URL+`>; rel="alternate"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: server.Client(),
			logger:     slog.Default(),
		}

		chains, err := client.fetchAlternateChains(context.Background(), server.URL)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(chains) != 1 {
			t.Errorf("expected 1 chain, got %d", len(chains))
		}
	})

	t.Run("alternate chain fetch fails", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Link", `<http://invalid-url-that-doesnt-exist.local/cert>; rel="alternate"`)
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		client := &Client{
			httpClient: &http.Client{Timeout: 100 * time.Millisecond},
			logger:     slog.Default(),
		}

		_, err := client.fetchAlternateChains(context.Background(), server.URL)
		if !errors.Is(err, ErrNoAlternateChains) {
			t.Errorf("expected ErrNoAlternateChains when all fetches fail, got %v", err)
		}
	})
}

// =============================================================================
// GetOCSP with HTTP server mock (ocsp.go)
// =============================================================================

func TestGetOCSP_HTTPMock_Client90(t *testing.T) {
	// Create issuer key and cert
	issuerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issuerTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Issuer"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	issuerDER, _ := x509.CreateCertificate(rand.Reader, issuerTemplate, issuerTemplate, &issuerKey.PublicKey, issuerKey)
	issuer, _ := x509.ParseCertificate(issuerDER)

	// Create server that returns bad status
	t.Run("server returns non-200 status", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer server.Close()

		// Create a certificate with OCSP URL
		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for server error")
		}
	})

	t.Run("invalid OCSP response", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", OCSPContentType)
			w.Write([]byte("invalid ocsp response"))
		}))
		defer server.Close()

		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(3),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for invalid OCSP response")
		}
	})

	t.Run("request read error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Read but don't write anything - this will cause a read error
			_, _ = io.ReadAll(r.Body)
			// Close connection abruptly by not writing response
			hj, ok := w.(http.Hijacker)
			if ok {
				conn, _, _ := hj.Hijack()
				conn.Close()
			}
		}))
		defer server.Close()

		certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		certTemplate := &x509.Certificate{
			SerialNumber: big.NewInt(4),
			Subject:      pkix.Name{CommonName: "Test Cert"},
			NotBefore:    time.Now(),
			NotAfter:     time.Now().Add(24 * time.Hour),
			OCSPServer:   []string{server.URL},
		}
		certDER, _ := x509.CreateCertificate(rand.Reader, certTemplate, issuerTemplate, &certKey.PublicKey, issuerKey)
		cert, _ := x509.ParseCertificate(certDER)

		_, err := GetOCSP(context.Background(), cert, issuer, server.URL, server.Client())
		if err == nil {
			t.Error("expected error for connection error")
		}
	})
}

// =============================================================================
// Helper Functions
// =============================================================================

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

// cov90MockChallengeSolver for testing
type cov90MockChallengeSolver struct {
	solveErr   error
	cleanupErr error
}

func (m *cov90MockChallengeSolver) Type() string {
	return "test-01"
}

func (m *cov90MockChallengeSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	return m.solveErr
}

func (m *cov90MockChallengeSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	return m.cleanupErr
}
