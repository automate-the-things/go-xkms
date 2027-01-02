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

//go:build azurekv

package embeddednode

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	cloudSealCredentialCases[seal.StrategyAzureKV] = cloudSealCredentialCase{
		provider: cloudidentity.ProviderAzure,
		scope:    "https://vault.azure.net/.default",
		configure: func(cfg *config.Config, setting string) {
			cfg.Backends.AzureKV = &config.AzureKVConfig{
				VaultURL:         "https://unit.vault.azure.net/",
				TenantID:         "static-tenant",
				ClientID:         "static-client",
				ClientSecret:     &types.SecretValue{Raw: "credential://static"},
				CredentialSource: setting,
			}
		},
		source: func(t *testing.T, cfg *config.Config) (cloudidentity.Source, error) {
			got, err := azureKVNodeSealConfig(cfg, storage.NewMemory(), ownPresealRead(cfg, testLogger()))
			if err != nil {
				return nil, err
			}
			require.Empty(t, got.TenantID)
			require.Empty(t, got.ClientID)
			require.Nil(t, got.ClientSecret)
			return got.Credentials, nil
		},
	}
}

func TestAzureKVNodeSealConfig_MapsBackendsAzureKV(t *testing.T) {
	metadata := storage.NewMemory()
	cfg := &config.Config{Backends: config.BackendsConfig{AzureKV: &config.AzureKVConfig{
		VaultURL:           "http://localhost:8443",
		ClientID:           "ignored-by-the-node-seal",
		AllowLocalVaultURL: true,
		CredentialSource:   "instance",
	}}}

	got, err := azureKVNodeSealConfig(cfg, metadata, ownPresealRead(cfg, testLogger()))
	require.NoError(t, err)
	require.NotNil(t, got.Credentials)
	require.Equal(t, &azurekv.Config{
		VaultURL:           "http://localhost:8443",
		AllowLocalVaultURL: true,
		KeyStorage:         metadata,
		CertStorage:        metadata,
		Credentials:        got.Credentials,
	}, got)
}

func TestBuildAzureKVNodeSealBackend_RequiresBackendsAzureKV(t *testing.T) {
	provider, err := buildAzureKVNodeSealBackend(context.Background(), &config.Config{}, storage.NewMemory(), testLogger(), nil)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.Nil(t, provider)
}

// TestBuildAzureKVNodeSealBackend_RefusesAnInvalidBackendsAzureKV proves a
// backends.azurekv section the Azure Key Vault backend cannot be built from
// refuses the node seal with the backend's typed error and no provider.
func TestBuildAzureKVNodeSealBackend_RefusesAnInvalidBackendsAzureKV(t *testing.T) {
	tests := []struct {
		name     string
		azureCfg *config.AzureKVConfig
		want     error
	}{
		{name: "missing vault URL", azureCfg: &config.AzureKVConfig{CredentialSource: "instance"}, want: azurekv.ErrInvalidConfig},
		{name: "malformed vault URL", azureCfg: &config.AzureKVConfig{VaultURL: "not a url", CredentialSource: "instance"}, want: azurekv.ErrInvalidVaultURL},
		{name: "local vault URL without opt-in", azureCfg: &config.AzureKVConfig{VaultURL: "https://localhost:8443", CredentialSource: "instance"}, want: azurekv.ErrLocalVaultURLNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Backends: config.BackendsConfig{AzureKV: tt.azureCfg}}

			provider, err := buildAzureKVNodeSealBackend(context.Background(), cfg, storage.NewMemory(), testLogger(), ownPresealRead(cfg, testLogger()))
			require.ErrorIs(t, err, tt.want)
			require.Nil(t, provider)
		})
	}
}
