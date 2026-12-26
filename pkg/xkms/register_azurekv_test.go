//go:build azurekv

// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package xkms

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/stretchr/testify/require"
)

func init() {
	cloudFactoryCases = append(cloudFactoryCases, cloudFactoryCase{
		backend:  BackendAzureKV,
		settings: map[string]interface{}{"vault_url": "https://myvault.vault.azure.net/"},
		build: func(settings map[string]interface{}) (cloudFactoryConfig, error) {
			cfg, err := azureKVFactoryConfig(settings)
			if err != nil {
				return cloudFactoryConfig{}, err
			}
			return cloudFactoryConfig{validate: cfg.Validate, keyStorage: cfg.KeyStorage, certStorage: cfg.CertStorage}, nil
		},
	})
}

// localAzureVaultURL is a vault_url that is well-formed but names the local
// development endpoint, so azurekv.Config.Validate's AllowLocalVaultURL gate
// is exercised regardless of what happens afterward (#140).
const localAzureVaultURL = "https://127.0.0.1:8443/"

// TestNewAzureKVKeyProvider_AllowLocalVaultURLRefusedByDefault proves that
// the AutoInitialize map-based config path defaults "allow_local_vault_url"
// to false, both when the key is absent and when it is explicitly false: a
// local vault_url is refused with azurekv.ErrLocalVaultURLNotAllowed.
func TestNewAzureKVKeyProvider_AllowLocalVaultURLRefusedByDefault(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]interface{}
	}{
		{
			name: "key absent",
			config: map[string]interface{}{
				"vault_url": localAzureVaultURL,
			},
		},
		{
			name: "key explicitly false",
			config: map[string]interface{}{
				"vault_url":             localAzureVaultURL,
				"allow_local_vault_url": false,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kp, err := newAzureKVKeyProvider(tt.config)
			require.Error(t, err)
			require.ErrorIs(t, err, azurekv.ErrLocalVaultURLNotAllowed)
			// A refused config yields a nil interface, not one holding a nil pointer.
			require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
		})
	}
}

// TestNewAzureKVKeyProvider_AllowLocalVaultURLTrue proves that
// "allow_local_vault_url": true reaches azurekv.Config.AllowLocalVaultURL:
// the local-vault-URL gate no longer fires and the backend is constructed.
func TestNewAzureKVKeyProvider_AllowLocalVaultURLTrue(t *testing.T) {
	kp, err := newAzureKVKeyProvider(map[string]interface{}{
		"vault_url":             localAzureVaultURL,
		"allow_local_vault_url": true,
	})
	require.NoError(t, err)
	require.NotNil(t, kp)
	require.NoError(t, kp.Close())
}

// TestNewAzureKVKeyProvider_AllowLocalVaultURLInvalidType proves that a
// non-bool value under "allow_local_vault_url" fails with
// ErrInvalidBackendConfigValue instead of being silently ignored.
func TestNewAzureKVKeyProvider_AllowLocalVaultURLInvalidType(t *testing.T) {
	_, err := newAzureKVKeyProvider(map[string]interface{}{
		"vault_url":             "https://myvault.vault.azure.net/",
		"allow_local_vault_url": "yes",
	})
	require.Error(t, err)
	require.ErrorIs(t, err, ErrInvalidBackendConfigValue)
}
