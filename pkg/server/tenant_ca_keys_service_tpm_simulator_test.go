// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

//go:build tpm_simulator

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// A server with a TPM offers the key service the TPM a tenant's keys are made
// in: it answers for its curves until it is released, and can be opened again.
func TestTenantCAKeys_TenantTPMOpened(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := createMinimalConfig(t)
	cfg.Backends.TPM2 = &config.TPM2Config{Enabled: true, UseSimulator: true}
	cfg.CA = testFirstBootCAConfig()
	srv, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })

	backend, err := xkms.GetBackend("tpm2")
	require.NoError(t, err)
	before, err := srv.TPMPolicyService().Scopes(context.Background())
	require.NoError(t, err)
	require.NotContains(t, before, "acme")
	for range 2 {
		tpm, release, err := namedKeyBackend{Backend: backend, server: srv}.TenantTPM(context.Background(), "acme")
		require.NoError(t, err)
		require.NotNil(t, tpm)
		require.NotNil(t, release)
		curves, err := tpm.SupportedECCCurves()
		require.NoError(t, err)
		assert.NotEmpty(t, curves)
		require.NoError(t, release())
	}
	after, err := srv.TPMPolicyService().Scopes(context.Background())
	require.NoError(t, err)
	assert.Equal(t, before, after, "asking what keys the TPM makes provisions nothing")

	// Opening the tenant's scope is what provisions it.
	scope, err := srv.TPMPolicyService().ScopeTPM(context.Background(), "acme")
	require.NoError(t, err)
	require.NoError(t, scope.Close())
	after, err = srv.TPMPolicyService().Scopes(context.Background())
	require.NoError(t, err)
	assert.Contains(t, after, "acme")
}
