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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// =============================================================================
// ARI SupportsARI Error Path (line 347)
// =============================================================================

func TestSupportsARI_ErrorPathCoverageFinal(t *testing.T) {
	// Create a server that returns an error for directory fetch
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Return invalid response to cause error
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type": "urn:ietf:params:acme:error:serverInternal", "detail": "test error"}`))
	}))
	defer server.Close()

	client, err := createMinimalTestClientCoverageFinal(server.URL + "/directory")
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	ctx := context.Background()
	supported, err := client.SupportsARI(ctx)

	// Should return error (not ErrARINotSupported)
	if err == nil {
		t.Error("expected error from SupportsARI")
	}
	if supported {
		t.Error("expected supported=false on error")
	}
}

// =============================================================================
// ARI GetCertificateIDFromHash Return Path (line 333)
// =============================================================================

func TestGetCertificateIDFromHash_ShortHashCoverageFinal(t *testing.T) {
	// This tests the else branch at line 333 where encoded length <= 32
	// SHA256 produces 32 bytes, base64url produces ~43 chars, so this
	// path is actually never hit with real data. But we test the function works.
	cert := createTestCertWithSerialCoverageFinal(t, "test", big.NewInt(1))

	id := GetCertificateIDFromHash(cert)
	if id == "" {
		t.Error("expected non-empty certificate ID")
	}
	// SHA256 of cert DER -> 32 bytes -> base64url = 43 chars -> truncated to 32
	if len(id) != 32 {
		t.Errorf("expected ID length 32, got %d", len(id))
	}
}

func TestGetCertificateIDFromHash_EmptyRawCoverageFinal(t *testing.T) {
	// Test with certificate that has empty Raw field
	cert := &x509.Certificate{
		Raw: []byte{}, // Empty
	}

	id := GetCertificateIDFromHash(cert)
	if id != "" {
		t.Errorf("expected empty ID for cert with empty Raw, got: %s", id)
	}
}

// =============================================================================
// Resolver SolveWithCleanup Solver Not Found After Solve (line 297-299)
// =============================================================================

func TestChallengeResolver_SolveWithCleanup_SolverRemovedAfterSolveCoverageFinal(t *testing.T) {
	resolver := NewChallengeResolver()

	// Create a solver that unregisters itself after solve
	solved := false
	cleanups := 0
	solver := &mockSolverWithUnregisterCoverageFinal{
		typeName: "http-01",
		solveFn: func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
			solved = true
			// Unregister the solver after solving - simulating edge case
			resolver.UnregisterSolver("http-01")
			return nil
		},
		cleanupFn: func(ctx context.Context, domain string, challenge *acme.Challenge) error {
			cleanups++
			return nil
		},
	}

	_ = resolver.RegisterSolver(solver)

	authz := &acme.Authorization{
		Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
		Challenges: []*acme.Challenge{
			{Type: "http-01", Token: "test-token"},
		},
	}

	ctx := context.Background()
	err := resolver.SolveWithCleanup(ctx, authz, "key-auth", nil)

	if !solved {
		t.Error("expected solver to be called")
	}

	// The solver that set the challenge up cleans it up, registered or not.
	if err != nil {
		t.Errorf("SolveWithCleanup: %v", err)
	}
	if cleanups != 1 {
		t.Errorf("cleanups = %d, want 1", cleanups)
	}
}

// =============================================================================
// encodePrivateKeyPEM ECDSA Marshal Error Path (line 245-247)
// =============================================================================

func TestEncodePrivateKeyPEM_ECDSAMarshalErrorCoverageFinal(t *testing.T) {
	// Create an ECDSA key with a nil curve to trigger the marshal error.
	// The raw X/Y/D fields are assigned directly and SA1019 is suppressed
	// deliberately: a key with NO curve cannot be produced by any supported
	// constructor -- ecdsa.ParseRawPrivateKey and ParseUncompressedPublicKey
	// both require a curve and validate against it -- and a key that fails to
	// marshal is precisely the input this error path exists to handle.
	invalidKey := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: nil,           // Invalid curve
			X:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
			Y:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
		},
		D: big.NewInt(1), //nolint:staticcheck // SA1019: see above
	}

	_, err := encodePrivateKeyPEM(invalidKey)
	if err == nil {
		t.Error("expected error for invalid ECDSA key")
	}
}

// =============================================================================
// encodePrivateKeyPEM Ed25519 Success Path (line 252-260)
// =============================================================================

func TestEncodePrivateKeyPEM_Ed25519SuccessCoverageFinal(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	pemData, err := encodePrivateKeyPEM(priv)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(pemData) == 0 {
		t.Error("expected non-empty PEM output")
	}

	// Verify PEM structure
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Error("expected valid PEM block")
		return
	}
	if block.Type != "PRIVATE KEY" {
		t.Errorf("expected type 'PRIVATE KEY', got %s", block.Type)
	}
}

// =============================================================================
// DNS Solver CheckDNSFromAuthoritative Error Path (line 421-423)
// =============================================================================

func TestCheckDNSFromAuthoritative_PropagationCheckErrorCoverageFinal(t *testing.T) {
	checkFunc := CheckDNSFromAuthoritative(WithNameserverLookup(failingNameservers()))

	// Use a completely invalid domain that will fail NS lookup
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.invalid-domain-12345.test.", "test-value")
	if err == nil {
		t.Error("expected error for invalid domain")
	}
}

func TestCheckDNSFromPublic_PropagationCheckErrorCoverageFinal(t *testing.T) {
	checkFunc := CheckDNSFromPublic(WithPropagationQuery(propagationResult(false)))

	// Use a domain that definitely doesn't have the TXT record
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.nonexistent-test-domain.example.", "expected-value")
	// Should return ErrDNSRecordNotPresent or propagation error
	if err == nil {
		t.Error("expected error for nonexistent record")
	}
}

// =============================================================================
// DNS Solver CheckDNSFromNameservers Coverage
// =============================================================================

func TestCheckDNSFromNameservers_NotPresentCoverageFinal(t *testing.T) {
	// Test with a domain that won't have our expected TXT record
	nameservers := []string{"8.8.8.8:53"}
	checkFunc := CheckDNSFromNameservers(nameservers, WithPropagationQuery(propagationResult(false)))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.nonexistent-domain-test.example.com.", "expected-value")
	// Should return ErrDNSRecordNotPresent since the record doesn't exist
	if err == nil {
		t.Error("expected error for nonexistent record")
	}
}

func TestCheckDNSFromNameservers_ErrorCoverageFinal(t *testing.T) {
	// Test with invalid nameserver that will cause an error
	nameservers := []string{"192.0.2.1:53"} // TEST-NET-1, won't respond
	checkFunc := CheckDNSFromNameservers(nameservers, WithPropagationQuery(propagationFailure()))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	err := checkFunc(ctx, "_acme-challenge.test.example.", "test-value")
	// Should return an error (either timeout or connection refused)
	if err == nil {
		t.Error("expected error for unreachable nameserver")
	}
}

// =============================================================================
// Helper Types and Functions
// =============================================================================

type mockSolverWithUnregisterCoverageFinal struct {
	typeName  string
	solveFn   func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error
	cleanupFn func(ctx context.Context, domain string, challenge *acme.Challenge) error
}

func (m *mockSolverWithUnregisterCoverageFinal) Type() string {
	return m.typeName
}

func (m *mockSolverWithUnregisterCoverageFinal) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	if m.solveFn != nil {
		return m.solveFn(ctx, domain, challenge, keyAuth)
	}
	return nil
}

func (m *mockSolverWithUnregisterCoverageFinal) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if m.cleanupFn != nil {
		return m.cleanupFn(ctx, domain, challenge)
	}
	return nil
}

func createMinimalTestClientCoverageFinal(directoryURL string) (*Client, error) {
	// Generate a simple key for the client
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	config := &Config{
		DirectoryURL: directoryURL,
	}

	// Create HTTP client
	httpClient := &http.Client{
		Transport: &http.Transport{},
		Timeout:   10 * time.Second,
	}

	return &Client{
		config:        config,
		httpClient:    httpClient,
		accountSigner: key,
		logger:        slog.Default(),
	}, nil
}

func createTestCertWithSerialCoverageFinal(t *testing.T, cn string, serial *big.Int) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	return cert
}

// Unused but needed for compilation
var _ = base64.StdEncoding
