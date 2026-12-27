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
	"errors"
	"testing"

	"golang.org/x/crypto/acme"
)

// =============================================================================
// Resolver Error Paths
// =============================================================================

func TestChallengeResolver_SolveWithCleanup_AllChallengesFailCoverage90(t *testing.T) {
	resolver := NewChallengeResolver()

	// Register a solver that always fails
	testErr := errors.New("test solver error")
	solver := &mockSolverCoverage90{
		typeName: "http-01",
		solveFn: func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
			return testErr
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
	if err == nil {
		t.Error("expected error when solver fails")
	}
}

// =============================================================================
// Helper Types and Functions
// =============================================================================

type mockSolverCoverage90 struct {
	typeName  string
	solveFn   func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error
	cleanupFn func(ctx context.Context, domain string, challenge *acme.Challenge) error
}

func (m *mockSolverCoverage90) Type() string {
	return m.typeName
}

func (m *mockSolverCoverage90) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	if m.solveFn != nil {
		return m.solveFn(ctx, domain, challenge, keyAuth)
	}
	return nil
}

func (m *mockSolverCoverage90) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	if m.cleanupFn != nil {
		return m.cleanupFn(ctx, domain, challenge)
	}
	return nil
}
