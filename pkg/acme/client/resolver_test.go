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
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/acme"
)

// mockSolver implements ChallengeSolver for testing
type mockSolver struct {
	challengeType string
	solveFunc     func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error
	cleanupFunc   func(ctx context.Context, domain string, challenge *acme.Challenge) error
	solveCalled   bool
	cleanupCalled bool
	mu            sync.Mutex
}

func newMockSolver(challengeType string) *mockSolver {
	return &mockSolver{
		challengeType: challengeType,
	}
}

func (m *mockSolver) Type() string {
	return m.challengeType
}

func (m *mockSolver) Solve(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
	m.mu.Lock()
	m.solveCalled = true
	m.mu.Unlock()

	if m.solveFunc != nil {
		return m.solveFunc(ctx, domain, challenge, keyAuth)
	}
	return nil
}

func (m *mockSolver) Cleanup(ctx context.Context, domain string, challenge *acme.Challenge) error {
	m.mu.Lock()
	m.cleanupCalled = true
	m.mu.Unlock()

	if m.cleanupFunc != nil {
		return m.cleanupFunc(ctx, domain, challenge)
	}
	return nil
}

func (m *mockSolver) wasSolveCalled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.solveCalled
}

func (m *mockSolver) wasCleanupCalled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cleanupCalled
}

func TestResolverNewChallengeResolver(t *testing.T) {
	resolver := NewChallengeResolver()

	if resolver == nil {
		t.Fatal("NewChallengeResolver returned nil")
	}

	if resolver.solvers == nil {
		t.Error("solvers map not initialized")
	}

	if len(resolver.preferences) != 3 {
		t.Errorf("expected 3 default preferences, got %d", len(resolver.preferences))
	}

	expectedPrefs := []string{"dns-01", "http-01", "tls-alpn-01"}
	for i, pref := range expectedPrefs {
		if resolver.preferences[i] != pref {
			t.Errorf("preference[%d]: expected %s, got %s", i, pref, resolver.preferences[i])
		}
	}
}

func TestResolverRegisterSolver(t *testing.T) {
	resolver := NewChallengeResolver()

	t.Run("register valid solver", func(t *testing.T) {
		solver := newMockSolver("dns-01")
		err := resolver.RegisterSolver(solver)
		if err != nil {
			t.Fatalf("RegisterSolver failed: %v", err)
		}

		registeredSolver, exists := resolver.GetSolver("dns-01")
		if !exists {
			t.Error("solver not found after registration")
		}
		if registeredSolver != solver {
			t.Error("registered solver does not match")
		}
	})

	t.Run("register nil solver", func(t *testing.T) {
		err := resolver.RegisterSolver(nil)
		if err == nil {
			t.Error("expected error for nil solver")
		}
		if !errors.Is(err, ErrNilChallenge) {
			t.Errorf("expected ErrNilChallenge, got %v", err)
		}
	})

	t.Run("replace existing solver", func(t *testing.T) {
		solver1 := newMockSolver("http-01")
		solver2 := newMockSolver("http-01")

		_ = resolver.RegisterSolver(solver1)
		_ = resolver.RegisterSolver(solver2)

		registeredSolver, _ := resolver.GetSolver("http-01")
		if registeredSolver != solver2 {
			t.Error("solver was not replaced")
		}
	})
}

func TestResolverRegisterSolverStrict(t *testing.T) {
	resolver := NewChallengeResolver()

	t.Run("register first solver", func(t *testing.T) {
		solver := newMockSolver("dns-01")
		err := resolver.RegisterSolverStrict(solver)
		if err != nil {
			t.Fatalf("RegisterSolverStrict failed: %v", err)
		}
	})

	t.Run("reject duplicate solver", func(t *testing.T) {
		solver := newMockSolver("dns-01")
		err := resolver.RegisterSolverStrict(solver)
		if err == nil {
			t.Error("expected error for duplicate solver")
		}
		if !errors.Is(err, ErrSolverAlreadyExists) {
			t.Errorf("expected ErrSolverAlreadyExists, got %v", err)
		}
	})

	t.Run("register nil solver strict", func(t *testing.T) {
		err := resolver.RegisterSolverStrict(nil)
		if err == nil {
			t.Error("expected error for nil solver")
		}
	})
}

func TestResolverUnregisterSolver(t *testing.T) {
	resolver := NewChallengeResolver()
	solver := newMockSolver("dns-01")
	_ = resolver.RegisterSolver(solver)

	t.Run("unregister existing solver", func(t *testing.T) {
		removed := resolver.UnregisterSolver("dns-01")
		if !removed {
			t.Error("expected true when removing existing solver")
		}

		_, exists := resolver.GetSolver("dns-01")
		if exists {
			t.Error("solver still exists after unregistration")
		}
	})

	t.Run("unregister non-existent solver", func(t *testing.T) {
		removed := resolver.UnregisterSolver("non-existent")
		if removed {
			t.Error("expected false when removing non-existent solver")
		}
	})
}

func TestResolverSetPreferences(t *testing.T) {
	resolver := NewChallengeResolver()

	t.Run("set new preferences", func(t *testing.T) {
		resolver.SetPreferences("http-01", "dns-01")

		prefs := resolver.GetPreferences()
		if len(prefs) != 2 {
			t.Fatalf("expected 2 preferences, got %d", len(prefs))
		}
		if prefs[0] != "http-01" || prefs[1] != "dns-01" {
			t.Error("preferences not set correctly")
		}
	})

	t.Run("set empty preferences", func(t *testing.T) {
		resolver.SetPreferences()
		prefs := resolver.GetPreferences()
		if len(prefs) != 0 {
			t.Errorf("expected 0 preferences, got %d", len(prefs))
		}
	})
}

func TestResolverGetPreferences(t *testing.T) {
	resolver := NewChallengeResolver()
	resolver.SetPreferences("a", "b", "c")

	prefs := resolver.GetPreferences()

	// Modify the returned slice
	prefs[0] = "modified"

	// Original should be unchanged
	originalPrefs := resolver.GetPreferences()
	if originalPrefs[0] != "a" {
		t.Error("GetPreferences should return a copy, not the original slice")
	}
}

func TestResolverGetSolver(t *testing.T) {
	resolver := NewChallengeResolver()

	t.Run("get existing solver", func(t *testing.T) {
		solver := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(solver)

		retrieved, exists := resolver.GetSolver("dns-01")
		if !exists {
			t.Error("solver should exist")
		}
		if retrieved != solver {
			t.Error("retrieved solver does not match")
		}
	})

	t.Run("get non-existent solver", func(t *testing.T) {
		_, exists := resolver.GetSolver("non-existent")
		if exists {
			t.Error("solver should not exist")
		}
	})
}

func TestResolverHasSolver(t *testing.T) {
	resolver := NewChallengeResolver()
	solver := newMockSolver("dns-01")
	_ = resolver.RegisterSolver(solver)

	if !resolver.HasSolver("dns-01") {
		t.Error("HasSolver should return true for registered solver")
	}

	if resolver.HasSolver("http-01") {
		t.Error("HasSolver should return false for unregistered solver")
	}
}

func TestResolverListSolvers(t *testing.T) {
	resolver := NewChallengeResolver()

	t.Run("empty resolver", func(t *testing.T) {
		solvers := resolver.ListSolvers()
		if len(solvers) != 0 {
			t.Errorf("expected 0 solvers, got %d", len(solvers))
		}
	})

	t.Run("with registered solvers", func(t *testing.T) {
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))
		_ = resolver.RegisterSolver(newMockSolver("http-01"))

		solvers := resolver.ListSolvers()
		if len(solvers) != 2 {
			t.Errorf("expected 2 solvers, got %d", len(solvers))
		}
	})
}

func TestResolverSolverCount(t *testing.T) {
	resolver := NewChallengeResolver()

	if resolver.SolverCount() != 0 {
		t.Error("expected 0 solvers initially")
	}

	_ = resolver.RegisterSolver(newMockSolver("dns-01"))
	if resolver.SolverCount() != 1 {
		t.Error("expected 1 solver after registration")
	}

	_ = resolver.RegisterSolver(newMockSolver("http-01"))
	if resolver.SolverCount() != 2 {
		t.Error("expected 2 solvers after second registration")
	}
}

func TestResolverSelectChallenge(t *testing.T) {
	t.Run("select preferred challenge", func(t *testing.T) {
		resolver := NewChallengeResolver()
		resolver.SetPreferences("dns-01", "http-01")
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))
		_ = resolver.RegisterSolver(newMockSolver("http-01"))

		authz := &acme.Authorization{
			Challenges: []*acme.Challenge{
				{Type: "http-01", Status: acme.StatusPending},
				{Type: "dns-01", Status: acme.StatusPending},
			},
		}

		challenge, solver, err := resolver.SelectChallenge(authz)
		if err != nil {
			t.Fatalf("SelectChallenge failed: %v", err)
		}
		if challenge.Type != "dns-01" {
			t.Errorf("expected dns-01 (preferred), got %s", challenge.Type)
		}
		if solver.Type() != "dns-01" {
			t.Error("solver type mismatch")
		}
	})

	t.Run("fallback to available challenge", func(t *testing.T) {
		resolver := NewChallengeResolver()
		resolver.SetPreferences("dns-01") // Only prefer dns-01
		_ = resolver.RegisterSolver(newMockSolver("http-01"))

		authz := &acme.Authorization{
			Challenges: []*acme.Challenge{
				{Type: "http-01", Status: acme.StatusPending},
				{Type: "dns-01", Status: acme.StatusPending},
			},
		}

		challenge, _, err := resolver.SelectChallenge(authz)
		if err != nil {
			t.Fatalf("SelectChallenge failed: %v", err)
		}
		if challenge.Type != "http-01" {
			t.Errorf("expected http-01 (fallback), got %s", challenge.Type)
		}
	})

	t.Run("skip invalid challenges", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))
		_ = resolver.RegisterSolver(newMockSolver("http-01"))

		authz := &acme.Authorization{
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusInvalid}, // Should be skipped
				{Type: "http-01", Status: acme.StatusPending},
			},
		}

		challenge, _, err := resolver.SelectChallenge(authz)
		if err != nil {
			t.Fatalf("SelectChallenge failed: %v", err)
		}
		if challenge.Type != "http-01" {
			t.Errorf("expected http-01 (dns-01 is invalid), got %s", challenge.Type)
		}
	})

	t.Run("no supported challenge", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))

		authz := &acme.Authorization{
			Challenges: []*acme.Challenge{
				{Type: "http-01", Status: acme.StatusPending},
			},
		}

		_, _, err := resolver.SelectChallenge(authz)
		if err == nil {
			t.Error("expected error for unsupported challenge")
		}
		if !errors.Is(err, ErrNoChallengeSupported) {
			t.Errorf("expected ErrNoChallengeSupported, got %v", err)
		}
	})

	t.Run("nil authorization", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_, _, err := resolver.SelectChallenge(nil)
		if err == nil {
			t.Error("expected error for nil authorization")
		}
		if !errors.Is(err, ErrNilAuthorization) {
			t.Errorf("expected ErrNilAuthorization, got %v", err)
		}
	})

	t.Run("skip nil challenges", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(newMockSolver("http-01"))

		authz := &acme.Authorization{
			Challenges: []*acme.Challenge{
				nil, // Should be skipped
				{Type: "http-01", Status: acme.StatusPending},
			},
		}

		challenge, _, err := resolver.SelectChallenge(authz)
		if err != nil {
			t.Fatalf("SelectChallenge failed: %v", err)
		}
		if challenge.Type != "http-01" {
			t.Errorf("expected http-01, got %s", challenge.Type)
		}
	})
}

func TestResolverSolve(t *testing.T) {
	t.Run("successful solve", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		ctx := context.Background()
		challenge, err := resolver.Solve(ctx, authz, "keyAuth123")
		if err != nil {
			t.Fatalf("Solve failed: %v", err)
		}
		if challenge == nil {
			t.Fatal("Solve returned nil challenge")
		}
		if !mockSolv.wasSolveCalled() {
			t.Error("Solve method was not called on solver")
		}
	})

	t.Run("solve with solver error", func(t *testing.T) {
		resolver := NewChallengeResolver()
		expectedErr := errors.New("solver error")
		mockSolv := newMockSolver("dns-01")
		mockSolv.solveFunc = func(ctx context.Context, domain string, challenge *acme.Challenge, keyAuth string) error {
			return expectedErr
		}
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending},
			},
		}

		_, err := resolver.Solve(context.Background(), authz, "keyAuth")
		if err == nil {
			t.Error("expected error from solver")
		}
		if !errors.Is(err, expectedErr) {
			t.Errorf("expected solver error, got %v", err)
		}
	})

	t.Run("solve with nil authorization", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_, err := resolver.Solve(context.Background(), nil, "keyAuth")
		if err == nil {
			t.Error("expected error for nil authorization")
		}
		if !errors.Is(err, ErrNilAuthorization) {
			t.Errorf("expected ErrNilAuthorization, got %v", err)
		}
	})

	t.Run("solve with empty keyAuth", func(t *testing.T) {
		resolver := NewChallengeResolver()
		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
		}
		_, err := resolver.Solve(context.Background(), authz, "")
		if err == nil {
			t.Error("expected error for empty keyAuth")
		}
		if !errors.Is(err, ErrEmptyKeyAuth) {
			t.Errorf("expected ErrEmptyKeyAuth, got %v", err)
		}
	})

	t.Run("solve with empty domain", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: ""}, // Empty domain
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending},
			},
		}

		_, err := resolver.Solve(context.Background(), authz, "keyAuth")
		if err == nil {
			t.Error("expected error for empty domain")
		}
		if !errors.Is(err, ErrEmptyDomain) {
			t.Errorf("expected ErrEmptyDomain, got %v", err)
		}
	})
}

func TestResolverSolveWithCleanup(t *testing.T) {
	t.Run("successful solve with cleanup", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		afterSolveCalled := false
		err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", func(ctx context.Context, challenge *acme.Challenge) error {
			afterSolveCalled = true
			return nil
		})
		if err != nil {
			t.Fatalf("SolveWithCleanup failed: %v", err)
		}
		if !afterSolveCalled {
			t.Error("afterSolve callback was not called")
		}
		if !mockSolv.wasCleanupCalled() {
			t.Error("Cleanup was not called")
		}
	})

	t.Run("cleanup on afterSolve error", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		expectedErr := errors.New("afterSolve error")
		err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", func(ctx context.Context, challenge *acme.Challenge) error {
			return expectedErr
		})
		if !errors.Is(err, expectedErr) {
			t.Errorf("expected afterSolve error, got %v", err)
		}
		// Cleanup should still be called
		if !mockSolv.wasCleanupCalled() {
			t.Error("Cleanup should be called even on error")
		}
	})

	t.Run("nil afterSolve function", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", nil)
		if err != nil {
			t.Fatalf("SolveWithCleanup with nil callback failed: %v", err)
		}
		if !mockSolv.wasCleanupCalled() {
			t.Error("Cleanup should be called")
		}
	})

	t.Run("cleanup failure is joined into the returned error", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		cleanupErr := errors.New("stale TXT record could not be removed")
		mockSolv.cleanupFunc = func(ctx context.Context, domain string, challenge *acme.Challenge) error {
			return cleanupErr
		}
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", func(ctx context.Context, challenge *acme.Challenge) error {
			return nil
		})
		if err == nil {
			t.Fatal("expected an error when cleanup fails")
		}
		if !errors.Is(err, cleanupErr) {
			t.Errorf("expected returned error to wrap cleanup error, got %v", err)
		}
		if !errors.Is(err, ErrChallengeCleanupFailed) {
			t.Errorf("expected returned error to match ErrChallengeCleanupFailed, got %v", err)
		}
	})

	t.Run("cleanup failure is joined with the afterSolve error, not hidden by it", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		cleanupErr := errors.New("stale TXT record could not be removed")
		mockSolv.cleanupFunc = func(ctx context.Context, domain string, challenge *acme.Challenge) error {
			return cleanupErr
		}
		_ = resolver.RegisterSolver(mockSolv)

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Type: "dns", Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "dns-01", Status: acme.StatusPending, Token: "test-token"},
			},
		}

		afterSolveErr := errors.New("afterSolve error")
		err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", func(ctx context.Context, challenge *acme.Challenge) error {
			return afterSolveErr
		})
		if !errors.Is(err, afterSolveErr) {
			t.Errorf("expected returned error to wrap afterSolve error, got %v", err)
		}
		if !errors.Is(err, cleanupErr) {
			t.Errorf("expected returned error to also wrap cleanup error, got %v", err)
		}
	})

	t.Run("caller ended after the challenge was solved", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		mockSolv.cleanupFunc = func(ctx context.Context, domain string, challenge *acme.Challenge) error {
			return checkCleanupContext(ctx)
		}
		_ = resolver.RegisterSolver(mockSolv)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		err := resolver.SolveWithCleanup(ctx, cleanupTestAuthz(), "keyAuth", func(ctx context.Context, challenge *acme.Challenge) error {
			cancel()
			return ctx.Err()
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("expected context.Canceled, got %v", err)
		}
		if errors.Is(err, ErrChallengeCleanupFailed) {
			t.Errorf("cleanup had no usable context: %v", err)
		}
		if !mockSolv.wasCleanupCalled() {
			t.Error("Cleanup should be called after the caller ended")
		}
	})
}

func TestResolverCleanup(t *testing.T) {
	t.Run("successful cleanup", func(t *testing.T) {
		resolver := NewChallengeResolver()
		mockSolv := newMockSolver("dns-01")
		_ = resolver.RegisterSolver(mockSolv)

		challenge := &acme.Challenge{Type: "dns-01", Token: "test-token"}
		err := resolver.Cleanup(context.Background(), "example.com", challenge)
		if err != nil {
			t.Fatalf("Cleanup failed: %v", err)
		}
		if !mockSolv.wasCleanupCalled() {
			t.Error("Cleanup was not called on solver")
		}
	})

	t.Run("cleanup with nil challenge", func(t *testing.T) {
		resolver := NewChallengeResolver()
		err := resolver.Cleanup(context.Background(), "example.com", nil)
		if err == nil {
			t.Error("expected error for nil challenge")
		}
		if !errors.Is(err, ErrNilChallenge) {
			t.Errorf("expected ErrNilChallenge, got %v", err)
		}
	})

	t.Run("cleanup with empty domain", func(t *testing.T) {
		resolver := NewChallengeResolver()
		challenge := &acme.Challenge{Type: "dns-01"}
		err := resolver.Cleanup(context.Background(), "", challenge)
		if err == nil {
			t.Error("expected error for empty domain")
		}
		if !errors.Is(err, ErrEmptyDomain) {
			t.Errorf("expected ErrEmptyDomain, got %v", err)
		}
	})

	t.Run("cleanup with unregistered solver", func(t *testing.T) {
		resolver := NewChallengeResolver()
		challenge := &acme.Challenge{Type: "dns-01"}
		err := resolver.Cleanup(context.Background(), "example.com", challenge)
		if err == nil {
			t.Error("expected error for unregistered solver")
		}
		if !errors.Is(err, ErrNoSolverRegistered) {
			t.Errorf("expected ErrNoSolverRegistered, got %v", err)
		}
	})
}

// TestResolverCleanup_SolverOfTheChallenge: Cleanup goes to the solver that
// solved the challenge, whatever has happened to its registration since, and
// the resolver keeps that solver until a cleanup succeeded.
func TestResolverCleanup_SolverOfTheChallenge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, *ChallengeResolver)
	}{
		{"replaced", func(t *testing.T, r *ChallengeResolver) {
			other := newMockSolver("dns-01")
			t.Cleanup(func() {
				if other.wasCleanupCalled() {
					t.Error("the solver registered since was asked to clean up")
				}
			})
			if err := r.RegisterSolver(other); err != nil {
				t.Fatal(err)
			}
		}},
		{"unregistered", func(t *testing.T, r *ChallengeResolver) {
			if !r.UnregisterSolver("dns-01") {
				t.Fatal("the solver was not registered")
			}
		}},
		{"resolver closed", func(t *testing.T, r *ChallengeResolver) {
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			solver := newMockSolver("dns-01")
			cleanupErr := errors.New("provider unavailable")
			cleanups := 0
			solver.cleanupFunc = func(context.Context, string, *acme.Challenge) error {
				if cleanups++; cleanups == 1 {
					return cleanupErr
				}
				return nil
			}
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			challenge, err := resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth")
			if err != nil {
				t.Fatal(err)
			}
			tc.change(t, resolver)

			if err := resolver.Cleanup(ctx, "example.com", challenge); !errors.Is(err, cleanupErr) {
				t.Fatalf("Cleanup = %v, want the failure of the solver used", err)
			}
			if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
				t.Fatalf("second Cleanup: %v", err)
			}
			if cleanups != 2 {
				t.Errorf("the solver was asked %d times, want 2", cleanups)
			}
			if n := len(resolver.outstanding); n != 0 {
				t.Errorf("%d challenges outstanding after the cleanup, want 0", n)
			}
		})
	}
}

// TestResolverCleanup_AfterFailedCleanup: a challenge whose cleanup failed
// inside the resolver can be cleaned up later, by the solver that was used.
func TestResolverCleanup_AfterFailedCleanup(t *testing.T) {
	for _, tc := range []struct {
		name     string
		solveErr error
	}{
		{name: "after a success"},
		{name: "after a failed solve", solveErr: errors.New("solve failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			solver := newMockSolver("dns-01")
			solver.solveFunc = func(context.Context, string, *acme.Challenge, string) error { return tc.solveErr }
			cleanups := 0
			solver.cleanupFunc = func(context.Context, string, *acme.Challenge) error {
				if cleanups++; cleanups == 1 {
					return errors.New("provider unavailable")
				}
				return nil
			}
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			authz := cleanupTestAuthz()
			err := resolver.SolveWithCleanup(context.Background(), authz, "keyAuth", nil)
			if !errors.Is(err, ErrChallengeCleanupFailed) || !errors.Is(err, tc.solveErr) && tc.solveErr != nil {
				t.Fatalf("err = %v, want the cleanup failure and %v", err, tc.solveErr)
			}
			resolver.UnregisterSolver("dns-01")
			if err := resolver.Cleanup(context.Background(), "example.com", authz.Challenges[0]); err != nil {
				t.Fatalf("Cleanup: %v", err)
			}
			if cleanups != 2 {
				t.Errorf("the solver was asked %d times, want 2", cleanups)
			}
			if n := len(resolver.outstanding); n != 0 {
				t.Errorf("%d challenges outstanding, want 0", n)
			}
		})
	}
}

// TestResolverCleanup_EverySolverUsed: a challenge that was solved by two
// solvers is cleaned up by both, and a retry goes only to the one that failed.
func TestResolverCleanup_EverySolverUsed(t *testing.T) {
	ctx := context.Background()
	resolver := NewChallengeResolver()
	cleanupErr := errors.New("provider unavailable")
	failing := true
	var cleaned []string
	var challenge *acme.Challenge
	for _, name := range []string{"first", "second"} {
		solver := newMockSolver("dns-01")
		solver.cleanupFunc = func(context.Context, string, *acme.Challenge) error {
			cleaned = append(cleaned, name)
			if name == "first" && failing {
				return cleanupErr
			}
			return nil
		}
		if err := resolver.RegisterSolver(solver); err != nil {
			t.Fatal(err)
		}
		var err error
		if challenge, err = resolver.Solve(ctx, cleanupTestAuthz(), "keyAuth"); err != nil {
			t.Fatal(err)
		}
	}

	if err := resolver.Cleanup(ctx, "example.com", challenge); !errors.Is(err, cleanupErr) {
		t.Errorf("Cleanup = %v, want the failure of the first solver", err)
	}
	failing = false
	if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
		t.Errorf("second Cleanup: %v", err)
	}
	if want := []string{"second", "first", "first"}; !slices.Equal(cleaned, want) {
		t.Errorf("cleaned up by %q, want %q", cleaned, want)
	}
	if n := len(resolver.outstanding); n != 0 {
		t.Errorf("%d challenges outstanding, want 0", n)
	}
}

// valueSolver is a solver of a type that cannot be compared.
type valueSolver struct {
	*mockSolver
	_ []string
}

// TestResolverCleanup_SolvedAgainBySameSolver: a solver that solved a
// challenge twice is asked to clean up each setup, so that both resources are
// released, also when the first attempt failed.
func TestResolverCleanup_SolvedAgainBySameSolver(t *testing.T) {
	for _, tc := range []struct {
		name string
		wrap func(*mockSolver) ChallengeSolver
	}{
		{"comparable", func(s *mockSolver) ChallengeSolver { return s }},
		{"not comparable", func(s *mockSolver) ChallengeSolver { return valueSolver{mockSolver: s} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			solver := newMockSolver("dns-01")
			// Each Solve creates one resource, and each Cleanup releases one.
			resources, cleanups := 0, 0
			failing := true
			solver.solveFunc = func(context.Context, string, *acme.Challenge, string) error { resources++; return nil }
			solver.cleanupFunc = func(context.Context, string, *acme.Challenge) error {
				cleanups++
				if failing {
					return errors.New("provider unavailable")
				}
				resources--
				return nil
			}
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(tc.wrap(solver)); err != nil {
				t.Fatal(err)
			}
			authz := cleanupTestAuthz()
			for range 2 {
				if _, err := resolver.Solve(ctx, authz, "keyAuth"); err != nil {
					t.Fatal(err)
				}
			}
			if err := resolver.Cleanup(ctx, "example.com", authz.Challenges[0]); err == nil {
				t.Error("the failed cleanups were not reported")
			}
			failing = false
			if err := resolver.Cleanup(ctx, "example.com", authz.Challenges[0]); err != nil {
				t.Fatal(err)
			}
			if resources != 0 {
				t.Errorf("%d resources left, want 0", resources)
			}
			if cleanups != 4 {
				t.Errorf("the solver was asked %d times, want twice for each setup", cleanups)
			}
			if n := len(resolver.outstanding); n != 0 {
				t.Errorf("%d challenges outstanding, want 0", n)
			}
		})
	}
}

// TestResolverCleanup_IdentifierSpelling: another spelling of a DNS name names
// the same setup. Any other identifier counts exactly as it is written, so that
// a cleanup under another spelling leaves its setup in place.
func TestResolverCleanup_IdentifierSpelling(t *testing.T) {
	for _, tc := range []struct {
		name, identifierType, solved, other string
		same                                bool
	}{
		{"DNS name, letter case", "dns", "Example.com", "example.COM", true},
		{"DNS name, trailing dot", "dns", "example.com", "example.com.", true},
		{"device, letter case", "permanent-identifier", "DeviceA", "devicea", false},
		{"device, trailing dot", "permanent-identifier", "DeviceA.", "DeviceA", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			solver := newMockSolver("device-attest-01")
			var cleaned []string
			solver.cleanupFunc = func(_ context.Context, domain string, _ *acme.Challenge) error {
				cleaned = append(cleaned, domain)
				return nil
			}
			resolver := NewChallengeResolver()
			if err := resolver.RegisterSolver(solver); err != nil {
				t.Fatal(err)
			}
			challenge := &acme.Challenge{Type: "device-attest-01", Status: acme.StatusPending, Token: "test-token"}
			authz := &acme.Authorization{
				Identifier: acme.AuthzID{Type: tc.identifierType, Value: tc.solved},
				Challenges: []*acme.Challenge{challenge},
			}
			if _, err := resolver.Solve(ctx, authz, "keyAuth"); err != nil {
				t.Fatal(err)
			}

			if err := resolver.Cleanup(ctx, tc.other, challenge); err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(cleaned, tc.solved); got != tc.same {
				t.Errorf("a cleanup for %q reached the setup of %q: %v, want %v", tc.other, tc.solved, got, tc.same)
			}
			want := 1
			if tc.same {
				want = 0
			}
			if n := len(resolver.outstanding); n != want {
				t.Errorf("%d challenges outstanding, want %d", n, want)
			}

			if err := resolver.Cleanup(ctx, tc.solved, challenge); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(cleaned, tc.solved) {
				t.Errorf("cleaned up %q, want %q among them", cleaned, tc.solved)
			}
			if n := len(resolver.outstanding); n != 0 {
				t.Errorf("%d challenges outstanding, want 0", n)
			}
		})
	}
}

// TestResolverCleanup_SolverChangesPayload: a solver that changes the payload
// and fails gets the original bytes at the next attempt.
func TestResolverCleanup_SolverChangesPayload(t *testing.T) {
	ctx := context.Background()
	const payload = `{"key":"value"}`
	solver := newMockSolver("dns-01")
	var got []string
	solver.cleanupFunc = func(_ context.Context, _ string, challenge *acme.Challenge) error {
		got = append(got, string(challenge.Payload))
		for i := range challenge.Payload {
			challenge.Payload[i] = 'x'
		}
		if len(got) == 1 {
			return errors.New("provider unavailable")
		}
		return nil
	}
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	authz := cleanupTestAuthz()
	authz.Challenges[0].Payload = []byte(payload)
	challenge, err := resolver.Solve(ctx, authz, "keyAuth")
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.Cleanup(ctx, "example.com", challenge); err == nil {
		t.Error("the failed cleanup was not reported")
	}
	if err := resolver.Cleanup(ctx, "example.com", challenge); err != nil {
		t.Errorf("second Cleanup: %v", err)
	}
	if want := []string{payload, payload}; !slices.Equal(got, want) {
		t.Errorf("payloads = %q, want %q", got, want)
	}
}

// TestResolverCleanup_WithoutASetupKeepsPayload: a solver that changes the
// payload leaves the caller's challenge alone also when no setup is
// outstanding, so a retry passes the original bytes.
func TestResolverCleanup_WithoutASetupKeepsPayload(t *testing.T) {
	const payload = `{"key":"value"}`
	solver := newMockSolver("dns-01")
	var got []string
	solver.cleanupFunc = func(_ context.Context, _ string, challenge *acme.Challenge) error {
		got = append(got, string(challenge.Payload))
		clear(challenge.Payload)
		challenge.Token = "changed"
		if len(got) == 1 {
			return errors.New("provider unavailable")
		}
		return nil
	}
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	challenge := cleanupTestAuthz().Challenges[0]
	token := challenge.Token
	challenge.Payload = []byte(payload)
	if err := resolver.Cleanup(context.Background(), "example.com", challenge); err == nil {
		t.Error("the failed cleanup was not reported")
	}
	if err := resolver.Cleanup(context.Background(), "example.com", challenge); err != nil {
		t.Errorf("second Cleanup: %v", err)
	}
	if want := []string{payload, payload}; !slices.Equal(got, want) {
		t.Errorf("payloads = %q, want %q", got, want)
	}
	if challenge.Token != token || string(challenge.Payload) != payload {
		t.Errorf("the caller's challenge was changed: %+v", challenge)
	}
}

// TestResolverSolve_SolverSetsPayload: what a solver changes in the challenge
// during Solve reaches the caller, who accepts the challenge with it.
func TestResolverSolve_SolverSetsPayload(t *testing.T) {
	solver := newMockSolver("dns-01")
	solver.solveFunc = func(_ context.Context, _ string, challenge *acme.Challenge, _ string) error {
		challenge.Payload = []byte("from the solver")
		return nil
	}
	resolver := NewChallengeResolver()
	if err := resolver.RegisterSolver(solver); err != nil {
		t.Fatal(err)
	}
	authz := cleanupTestAuthz()
	challenge, err := resolver.Solve(context.Background(), authz, "keyAuth")
	if err != nil {
		t.Fatal(err)
	}
	if challenge != authz.Challenges[0] || string(challenge.Payload) != "from the solver" {
		t.Errorf("challenge = %+v, want the caller's with the solver's payload", challenge)
	}
}

func TestResolverClose(t *testing.T) {
	t.Run("close resolver", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(newMockSolver("dns-01"))

		err := resolver.Close()
		if err != nil {
			t.Fatalf("Close failed: %v", err)
		}

		if !resolver.IsClosed() {
			t.Error("resolver should be closed")
		}

		// Operations should fail after close
		err = resolver.RegisterSolver(newMockSolver("http-01"))
		if err == nil {
			t.Error("expected error after close")
		}
		if !errors.Is(err, ErrResolverClosed) {
			t.Errorf("expected ErrResolverClosed, got %v", err)
		}
	})

	t.Run("double close", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.Close()
		err := resolver.Close()
		if err != nil {
			t.Error("double close should not return error")
		}
	})

	t.Run("operations fail after close", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.Close()

		// GetSolver
		_, exists := resolver.GetSolver("dns-01")
		if exists {
			t.Error("GetSolver should return false after close")
		}

		// UnregisterSolver
		removed := resolver.UnregisterSolver("dns-01")
		if removed {
			t.Error("UnregisterSolver should return false after close")
		}

		// RegisterSolverStrict
		err := resolver.RegisterSolverStrict(newMockSolver("dns-01"))
		if !errors.Is(err, ErrResolverClosed) {
			t.Error("RegisterSolverStrict should fail after close")
		}

		// SelectChallenge
		_, _, err = resolver.SelectChallenge(&acme.Authorization{})
		if !errors.Is(err, ErrResolverClosed) {
			t.Error("SelectChallenge should fail after close")
		}

		// Solve
		_, err = resolver.Solve(context.Background(), &acme.Authorization{}, "keyAuth")
		if !errors.Is(err, ErrResolverClosed) {
			t.Error("Solve should fail after close")
		}
	})
}

// TestChallengeCleanupErrorErrorAndUnwrap covers ChallengeCleanupError's
// Error and Unwrap, and confirms Is matches ErrChallengeCleanupFailed via
// errors.Is rather than by identity on the wrapped cause.
func TestChallengeCleanupErrorErrorAndUnwrap(t *testing.T) {
	cause := errors.New("txt record still present")
	err := &ChallengeCleanupError{ChallengeType: "dns-01", Domain: "example.com", Err: cause}

	got := err.Error()
	if got == "" {
		t.Fatal("Error() returned an empty string")
	}
	if !strings.Contains(got, "dns-01") || !strings.Contains(got, "example.com") || !strings.Contains(got, cause.Error()) {
		t.Errorf("Error() = %q, want it to mention challenge type, domain and cause", got)
	}

	if err.Unwrap() != cause {
		t.Errorf("Unwrap() = %v, want %v", err.Unwrap(), cause)
	}

	if !errors.Is(err, ErrChallengeCleanupFailed) {
		t.Error("expected errors.Is to match ErrChallengeCleanupFailed")
	}
	if errors.Is(err, ErrResolverClosed) {
		t.Error("Is must not match a sentinel that is neither ErrChallengeCleanupFailed nor the wrapped cause")
	}
}

func TestResolverConcurrentAccess(t *testing.T) {
	resolver := NewChallengeResolver()
	var wg sync.WaitGroup

	// Concurrent registrations
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			solver := newMockSolver("type-" + string(rune('a'+idx)))
			_ = resolver.RegisterSolver(solver)
		}(i)
	}

	// Concurrent reads
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = resolver.ListSolvers()
			_ = resolver.SolverCount()
			_ = resolver.GetPreferences()
		}()
	}

	wg.Wait()

	// Verify state is consistent
	if resolver.SolverCount() != 10 {
		t.Errorf("expected 10 solvers, got %d", resolver.SolverCount())
	}
}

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

func TestChallengeResolver_AdditionalCoverage91(t *testing.T) {
	t.Run("RegisterSolver nil", func(t *testing.T) {
		resolver := NewChallengeResolver()
		err := resolver.RegisterSolver(nil)
		if err == nil {
			t.Error("expected error for nil solver")
		}
	})

	t.Run("RegisterSolver when closed", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.Close()

		err := resolver.RegisterSolver(&cov91MockChallengeSolver{})
		if !errors.Is(err, ErrResolverClosed) {
			t.Errorf("expected ErrResolverClosed, got %v", err)
		}
	})

	t.Run("GetSolver for registered type", func(t *testing.T) {
		resolver := NewChallengeResolver()
		solver := &cov91MockChallengeSolver{}
		_ = resolver.RegisterSolver(solver)

		retrieved, ok := resolver.GetSolver("mock-01")
		if !ok || retrieved == nil {
			t.Error("expected solver to be found")
		}
	})

	t.Run("GetSolver for unregistered type", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_, ok := resolver.GetSolver("unknown-01")
		if ok {
			t.Error("expected false for unregistered solver")
		}
	})

	t.Run("HasSolver true", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.RegisterSolver(&cov91MockChallengeSolver{})

		if !resolver.HasSolver("mock-01") {
			t.Error("expected HasSolver to return true")
		}
	})

	t.Run("HasSolver false", func(t *testing.T) {
		resolver := NewChallengeResolver()

		if resolver.HasSolver("unknown-01") {
			t.Error("expected HasSolver to return false")
		}
	})

	t.Run("Solve nil authorization", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_, err := resolver.Solve(context.Background(), nil, "keyAuth")
		if !errors.Is(err, ErrNilAuthorization) {
			t.Errorf("expected ErrNilAuthorization, got %v", err)
		}
	})

	t.Run("Solve empty domain", func(t *testing.T) {
		resolver := NewChallengeResolver()
		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: ""},
			Challenges: []*acme.Challenge{
				{Type: "mock-01", Status: "pending"},
			},
		}
		_, err := resolver.Solve(context.Background(), authz, "keyAuth")
		if !errors.Is(err, ErrEmptyDomain) {
			t.Errorf("expected ErrEmptyDomain, got %v", err)
		}
	})

	t.Run("Solve empty keyAuth", func(t *testing.T) {
		resolver := NewChallengeResolver()
		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "mock-01", Status: "pending"},
			},
		}
		_, err := resolver.Solve(context.Background(), authz, "")
		if !errors.Is(err, ErrEmptyKeyAuth) {
			t.Errorf("expected ErrEmptyKeyAuth, got %v", err)
		}
	})

	t.Run("Solve when closed", func(t *testing.T) {
		resolver := NewChallengeResolver()
		_ = resolver.Close()

		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "mock-01", Status: "pending"},
			},
		}
		_, err := resolver.Solve(context.Background(), authz, "keyAuth")
		if !errors.Is(err, ErrResolverClosed) {
			t.Errorf("expected ErrResolverClosed, got %v", err)
		}
	})

	t.Run("Solve no matching solver", func(t *testing.T) {
		resolver := NewChallengeResolver()
		authz := &acme.Authorization{
			Identifier: acme.AuthzID{Value: "example.com"},
			Challenges: []*acme.Challenge{
				{Type: "unknown-01", Status: "pending"},
			},
		}
		_, err := resolver.Solve(context.Background(), authz, "keyAuth")
		if !errors.Is(err, ErrNoChallengeSupported) {
			t.Errorf("expected ErrNoChallengeSupported, got %v", err)
		}
	})

	t.Run("UnregisterSolver", func(t *testing.T) {
		resolver := NewChallengeResolver()
		solver := &cov91MockChallengeSolver{}
		resolver.RegisterSolver(solver)

		if !resolver.HasSolver("mock-01") {
			t.Fatal("solver should be registered")
		}

		resolver.UnregisterSolver("mock-01")

		if resolver.HasSolver("mock-01") {
			t.Error("solver should have been removed")
		}
	})

	t.Run("ListSolvers", func(t *testing.T) {
		resolver := NewChallengeResolver()
		resolver.RegisterSolver(&cov91MockChallengeSolver{})

		solvers := resolver.ListSolvers()
		found := false
		for _, s := range solvers {
			if s == "mock-01" {
				found = true
				break
			}
		}
		if !found {
			t.Error("expected mock-01 in solver list")
		}
	})

	t.Run("SolverCount", func(t *testing.T) {
		resolver := NewChallengeResolver()
		initialCount := resolver.SolverCount()

		resolver.RegisterSolver(&cov91MockChallengeSolver{})

		if resolver.SolverCount() != initialCount+1 {
			t.Error("expected solver count to increase by 1")
		}
	})

	t.Run("IsClosed false", func(t *testing.T) {
		resolver := NewChallengeResolver()
		if resolver.IsClosed() {
			t.Error("expected IsClosed to return false")
		}
	})

	t.Run("IsClosed true", func(t *testing.T) {
		resolver := NewChallengeResolver()
		resolver.Close()
		if !resolver.IsClosed() {
			t.Error("expected IsClosed to return true")
		}
	})
}
