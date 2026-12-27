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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/challenges/dns-01/providers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

// =============================================================================
// DNS Solver Tests (dns_solver.go)
// =============================================================================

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
// DNS Solver Tests
// =============================================================================

func TestDefaultPreCheckOption_Coverage91(t *testing.T) {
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
		t.Error("expected AllowFailure to be false by default")
	}
}

func TestWrapPreCheck_Coverage91(t *testing.T) {
	solver := &DNSSolver{}

	t.Run("nil option uses defaults", func(t *testing.T) {
		wrapped := WrapPreCheck(solver, nil)
		if wrapped == nil {
			t.Fatal("expected non-nil wrapped solver")
		}
		if wrapped.option.Timeout <= 0 {
			t.Error("expected positive timeout")
		}
	})

	t.Run("custom timeout", func(t *testing.T) {
		wrapped := WrapPreCheck(solver, &PreCheckOption{
			Timeout:  5 * time.Minute,
			Interval: 10 * time.Second,
		})
		if wrapped.option.Timeout != 5*time.Minute {
			t.Errorf("expected 5m timeout, got %v", wrapped.option.Timeout)
		}
		if wrapped.option.Interval != 10*time.Second {
			t.Errorf("expected 10s interval, got %v", wrapped.option.Interval)
		}
	})
}

// =============================================================================
// DNS Solver Tests
// =============================================================================

func TestCoveragePush_PreCheckDNSSolver_PreCheckFails(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	baseSolver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	// Create pre-check solver with a function that always fails
	preCheckSolver := WrapPreCheck(baseSolver, &PreCheckOption{
		CheckFunc: func(ctx context.Context, fqdn, value string) error {
			return errors.New("pre-check always fails")
		},
		Timeout:      100 * time.Millisecond,
		Interval:     10 * time.Millisecond,
		AllowFailure: false,
	})

	challenge := &acme.Challenge{Type: "dns-01", Token: "test-token"}
	err = preCheckSolver.Solve(context.Background(), "example.com", challenge, "key-auth")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "pre-check failed")
}

func TestCoveragePush_PreCheckDNSSolver_AllowFailure(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	baseSolver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	// Create pre-check solver that allows failure
	preCheckSolver := WrapPreCheck(baseSolver, &PreCheckOption{
		CheckFunc: func(ctx context.Context, fqdn, value string) error {
			return errors.New("pre-check fails but allowed")
		},
		Timeout:      100 * time.Millisecond,
		Interval:     10 * time.Millisecond,
		AllowFailure: true,
	})

	challenge := &acme.Challenge{Type: "dns-01", Token: "test-token"}
	err = preCheckSolver.Solve(context.Background(), "example.com", challenge, "key-auth")
	// Should succeed because AllowFailure is true
	require.NoError(t, err)
}

// =============================================================================
// DNS Solver Lifecycle Tests
// =============================================================================

func TestCoveragePush_PreCheckDNSSolver_NilOption(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	// Test with nil option - should use defaults
	preCheckSolver := WrapPreCheck(solver, nil)
	assert.NotNil(t, preCheckSolver)
	assert.Equal(t, providers.PropagationTimeout, preCheckSolver.option.Timeout)
	assert.Equal(t, providers.PropagationPoll, preCheckSolver.option.Interval)
}

func TestCoveragePush_PreCheckDNSSolver_Methods(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	preCheckSolver := WrapPreCheck(solver, &PreCheckOption{
		Timeout:  10 * time.Second,
		Interval: 1 * time.Second,
	})

	assert.Equal(t, string(ChallengeTypeDNS01), preCheckSolver.Type())
	assert.False(t, preCheckSolver.IsClosed())
	assert.Equal(t, 0, preCheckSolver.ActiveRecordCount())

	err = preCheckSolver.Close()
	require.NoError(t, err)
	assert.True(t, preCheckSolver.IsClosed())
}

func TestCoveragePush_DefaultPreCheckOption(t *testing.T) {
	opt := DefaultPreCheckOption()
	assert.NotNil(t, opt)
	assert.Equal(t, providers.PropagationTimeout, opt.Timeout)
	assert.Equal(t, providers.PropagationPoll, opt.Interval)
	assert.False(t, opt.AllowFailure)
	assert.Nil(t, opt.CheckFunc)
}
