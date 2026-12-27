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

// =============================================================================
// Resolver Tests (resolver.go)
// =============================================================================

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

// =============================================================================
// Solve with registered solver test
// =============================================================================

func TestChallengeResolver_SolveWithSolver_Coverage91(t *testing.T) {
	t.Run("Solve success with registered solver", func(t *testing.T) {
		resolver := NewChallengeResolver()
		solver := &cov91MockChallengeSolver{}
		resolver.RegisterSolver(solver)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "mock-01", Status: "pending", Token: "test-token"},
			},
		}

		challenge, err := resolver.Solve(context.Background(), authz, "keyAuth123")
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
		if challenge == nil {
			t.Error("expected non-nil challenge")
			return
		}
		if challenge.Type != "mock-01" {
			t.Errorf("expected challenge type 'mock-01', got %q", challenge.Type)
		}
	})

	t.Run("Solve with solver error", func(t *testing.T) {
		resolver := NewChallengeResolver()
		solveErr := errors.New("solver failed")
		solver := &cov91MockChallengeSolver{solveErr: solveErr}
		resolver.RegisterSolver(solver)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "mock-01", Status: "pending", Token: "test-token"},
			},
		}

		_, err := resolver.Solve(context.Background(), authz, "keyAuth123")
		if err == nil {
			t.Error("expected error from solver")
		}
	})
}

// =============================================================================
// Cleanup Tests
// =============================================================================

func TestChallengeResolver_Cleanup_Coverage91(t *testing.T) {
	t.Run("Cleanup with empty domain", func(t *testing.T) {
		resolver := NewChallengeResolver()
		err := resolver.Cleanup(context.Background(), "", nil)
		if err == nil {
			t.Error("expected error for empty domain")
		}
	})

	t.Run("Cleanup with nil challenge", func(t *testing.T) {
		resolver := NewChallengeResolver()
		err := resolver.Cleanup(context.Background(), "example.com", nil)
		if err == nil {
			t.Error("expected error for nil challenge")
		}
	})

	t.Run("Cleanup success", func(t *testing.T) {
		resolver := NewChallengeResolver()
		solver := &cov91MockChallengeSolver{}
		resolver.RegisterSolver(solver)

		challenge := &acme.Challenge{Type: "mock-01", Token: "test-token"}

		err := resolver.Cleanup(context.Background(), "example.com", challenge)
		if err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("Cleanup with solver error", func(t *testing.T) {
		resolver := NewChallengeResolver()
		cleanupErr := errors.New("cleanup failed")
		solver := &cov91MockChallengeSolver{cleanupErr: cleanupErr}
		resolver.RegisterSolver(solver)

		challenge := &acme.Challenge{Type: "mock-01", Token: "test-token"}

		err := resolver.Cleanup(context.Background(), "example.com", challenge)
		if err == nil {
			t.Error("expected error from cleanup")
		}
	})
}

// =============================================================================
// Resolver SolveWithCleanup Solver Not Found After Solve
// =============================================================================

func TestChallengeResolver_SolveWithCleanup_SolverRemovedAfterSolveCoverageFinal(t *testing.T) {
	resolver := NewChallengeResolver()

	// Create a solver that unregisters itself after solve
	solved := false
	solver := &mockSolverCoverage90{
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
