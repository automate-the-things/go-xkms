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

//go:build !awskms && !gcpkms && !azurekv && !pkcs11 && !vault && !frost

package server

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/pinselect"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ============================================================================
// Backend stub tests - only run when stubs are compiled in
// ============================================================================

// Test backend stub initialization with enabled configs

func TestServer_InitAWSKMSBackend_Stub(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.AWSKMS = &config.AWSKMSConfig{
		Enabled: true,
		Region:  "us-east-1",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// AWS KMS stub should be called but not add a backend (since it's a stub)
	// The warning is logged but no error returned
	assert.NotNil(t, server.backends)
}

func TestServer_InitAzureKVBackend_Stub(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.AzureKV = &config.AzureKVConfig{
		Enabled:  true,
		VaultURL: "https://test.vault.azure.net",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Azure KV stub should be called but not add a backend (since it's a stub)
	assert.NotNil(t, server.backends)
}

func TestServer_InitGCPKMSBackend_Stub(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.GCPKMS = &config.GCPKMSConfig{
		Enabled:   true,
		ProjectID: "test-project",
		Location:  "us-east1",
		KeyRing:   "test-ring",
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// GCP KMS stub should be called but not add a backend (since it's a stub)
	assert.NotNil(t, server.backends)
}

func TestServer_InitPKCS11Backend_Stub(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.PKCS11 = &config.PKCS11Config{
		Enabled: true,
		Library: "/usr/lib/softhsm/libsofthsm2.so",
		Token:   "test",
		// Pin stays nil: this stub build never reaches a real PKCS#11
		// login, and a *types.SecretValue reachable from *config.Config
		// must reference a secret held elsewhere (go-xkms#654) --
		// unconfigured is the correct shape for this test's purpose.
	}
	// The refusal comes before the backend-PIN step: a manual strategy,
	// which would otherwise wait for a PIN, never gets to ask for one.
	cfg.BackendPIN.Strategy = "manual"

	_, err := newServerWithCleanup(t, cfg)
	requirePKCS11NotCompiledIn(t, "New()", err)
	require.NotErrorIs(t, err, ErrBackendPINManualUnavailable)
	assert.Contains(t, err.Error(), "backend not compiled in: PKCS#11 (use -tags pkcs11)")
}

// An RNG explicitly in pkcs11 mode is refused the same way, in any spelling
// Config.Validate accepts.
func TestServer_New_RNGPKCS11ModeRefusedAsNotCompiledIn(t *testing.T) {
	for _, mode := range []string{"pkcs11", "PKCS11", "Pkcs11"} {
		t.Run(mode, func(t *testing.T) {
			xkms.Reset()
			defer xkms.Reset()

			cfg := createMinimalConfig(t)
			cfg.RNG.Mode = mode
			cfg.RNG.PKCS11 = &config.RNGPKCS11Config{PINRequired: true, PIN: &types.SecretValue{Raw: "credential://rng-pin"}}
			cfg.BackendPIN.Strategy = "manual"
			require.NoError(t, cfg.Validate())

			_, err := newServerWithCleanup(t, cfg)
			requirePKCS11NotCompiledIn(t, "New()", err)
		})
	}
}

// An RNG with an explicit pkcs11 fallback and a PIN credential reference is
// refused the same way, in any spelling Config.Validate accepts, before the
// backend-PIN step could wait on that PIN.
func TestServer_New_RNGPKCS11FallbackRefusedAsNotCompiledIn(t *testing.T) {
	for _, mode := range []string{"pkcs11", "PKCS11", "Pkcs11"} {
		t.Run(mode, func(t *testing.T) {
			xkms.Reset()
			defer xkms.Reset()

			cfg := createMinimalConfig(t)
			cfg.RNG.Mode = "software"
			cfg.RNG.FallbackMode = mode
			cfg.RNG.PKCS11 = &config.RNGPKCS11Config{PINRequired: true, PIN: &types.SecretValue{Raw: "credential://rng-pin"}}
			cfg.BackendPIN.Strategy = "manual"
			require.NoError(t, cfg.Validate())

			_, err := newServerWithCleanup(t, cfg)
			requirePKCS11NotCompiledIn(t, "New()", err)
			require.NotErrorIs(t, err, ErrBackendPINManualUnavailable)
		})
	}
}

// An explicitly configured sealed backend PIN strategy with no barrier
// (seal off) refuses to start: it never falls back (#2262).
func TestServer_New_SealedBackendPINWithoutBarrierFailsClosed(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	configurePINPolicyPKCS11(cfg, &types.SecretValue{Raw: "credential://rng-pin"})
	cfg.BackendPIN.Strategy = "sealed"

	server, err := New(cfg)
	if server != nil {
		_ = server.Shutdown()
	}
	require.Error(t, err)
	var unavailable *pinselect.BackendPINUnavailableError
	require.True(t, errors.As(err, &unavailable), "typed refusal is reachable: %v", err)
	assert.Equal(t, "no barrier", unavailable.Reason)
}

func TestServer_InitVaultBackend_Stub(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Backends.Vault = &config.VaultConfig{
		Enabled: true,
		Address: "http://localhost:8200",
		// Token stays nil: this stub build never reaches a real Vault
		// call, and a *types.SecretValue reachable from *config.Config
		// must reference a secret held elsewhere (go-xkms#654) --
		// unconfigured is the correct shape for this test's purpose.
	}

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	require.NotNil(t, server)
	defer func() { _ = server.Shutdown() }()

	// Vault stub should be called but not add a backend (since it's a stub)
	assert.NotNil(t, server.backends)
}
