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
	"crypto/rand"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// =============================================================================
// Resolver SolveWithCleanup Solver Not Found After Solve (line 297-299)
// =============================================================================

func TestChallengeResolver_SolveWithCleanup_SolverRemovedAfterSolveCoverageFinal(t *testing.T) {
	resolver := NewChallengeResolver()

	// Create a solver that unregisters itself after solve
	solved := false
	solver := &mockSolverWithUnregisterCoverageFinal{
		typeName: "http-01",
		solveFn: func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
			solved = true
			// Unregister the solver after solving - simulating edge case
			resolver.UnregisterSolver("http-01")
			return nil
		},
		cleanupFn: func(ctx context.Context, domain string, challenge *acme.Challenge) error {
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

	// Should return ErrNoSolverRegistered because solver was unregistered
	if err == nil {
		t.Error("expected error when solver not found after solve")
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
