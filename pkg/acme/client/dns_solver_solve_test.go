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

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

// =============================================================================
// DNS Solver Tests
// =============================================================================

func TestCoveragePush_DNSSolver_WaitForPropagation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider,
		WithPropagationCheck(100*time.Millisecond, 10*time.Millisecond),
		WithNameservers([]string{"127.0.0.1:53"}),
	)
	require.NoError(t, err)

	// waitForPropagation will timeout since there's no real DNS server
	err = solver.waitForPropagation(ctx, "_acme-challenge.test.com.", "test-value")
	require.Error(t, err)
}

func TestCoveragePush_DNSSolver_PropagationWaitWithContextCancel(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider,
		WithPropagationWait(100*time.Millisecond),
	)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	challenge := &acme.Challenge{Type: "dns-01", Token: "test-token"}
	err = solver.Solve(ctx, "example.com", challenge, "key-auth")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
}

// =============================================================================
// DNS Solver Lifecycle Tests
// =============================================================================

func TestCoveragePush_DNSSolver_SolveAfterClose(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	err = solver.Close()
	require.NoError(t, err)
	assert.True(t, solver.IsClosed())

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Solve(context.Background(), "example.com", challenge, "key-auth")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSSolverClosed)
}

func TestCoveragePush_DNSSolver_CleanupAfterClose(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	err = solver.Close()
	require.NoError(t, err)

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Cleanup(context.Background(), "example.com", challenge)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrDNSSolverClosed)
}

func TestCoveragePush_DNSSolver_SolveEmptyDomain(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Solve(context.Background(), "", challenge, "key-auth")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrEmptyDomain)
}

func TestCoveragePush_DNSSolver_SolveNilChallenge(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	err = solver.Solve(context.Background(), "example.com", nil, "key-auth")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNilChallenge)
}

func TestCoveragePush_DNSSolver_SolveEmptyKeyAuth(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Solve(context.Background(), "example.com", challenge, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrEmptyKeyAuth)
}

func TestCoveragePush_DNSSolver_CleanupEmptyDomain(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Cleanup(context.Background(), "", challenge)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrEmptyDomain)
}

func TestCoveragePush_DNSSolver_CleanupNilChallenge(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	err = solver.Cleanup(context.Background(), "example.com", nil)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrNilChallenge)
}

func TestCoveragePush_DNSSolver_CleanupNonExistentRecord(t *testing.T) {
	provider := &coveragePushDNSProvider{}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	// Cleanup without solving first - record doesn't exist
	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Cleanup(context.Background(), "example.com", challenge)
	require.NoError(t, err)
}

func TestCoveragePush_DNSSolver_CleanupProviderError(t *testing.T) {
	provider := &coveragePushDNSProvider{cleanupError: errors.New("cleanup failed")}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	// First solve to add record
	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Solve(context.Background(), "example.com", challenge, "key-auth")
	require.NoError(t, err)

	// Now cleanup should fail
	err = solver.Cleanup(context.Background(), "example.com", challenge)
	require.Error(t, err)
	var caErr *caerrors.TrustedCAError
	require.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.DNS, caErr.Type)
}

func TestCoveragePush_DNSSolver_PresentError(t *testing.T) {
	provider := &coveragePushDNSProvider{presentError: errors.New("present failed")}
	solver, err := NewDNSSolver(provider)
	require.NoError(t, err)

	challenge := &acme.Challenge{Type: "dns-01", Token: "test"}
	err = solver.Solve(context.Background(), "example.com", challenge, "key-auth")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to present record")
}
