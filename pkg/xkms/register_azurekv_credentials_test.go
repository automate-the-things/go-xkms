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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
)

func init() {
	FactoryConfigs[BackendAzureKV] = func(c map[string]interface{}) (interface{}, error) { return azureKVFactoryConfig(c) }
	credentialSourceCases = append(credentialSourceCases, credentialSourceCase{
		backend:  BackendAzureKV,
		settings: map[string]interface{}{"vault_url": "https://myvault.vault.azure.net/"},
		build: func(settings map[string]interface{}) (cloudidentity.Source, error) {
			cfg, err := azureKVFactoryConfig(settings)
			if err != nil {
				return nil, err
			}
			return cfg.Credentials, nil
		},
	})
}

// TestAzureKVFactoryConfig_SourceSealsNoClientSecret proves the factory makes a
// secret value of "client_secret" only when no source replaces it.
func TestAzureKVFactoryConfig_SourceSealsNoClientSecret(t *testing.T) {
	settings := map[string]interface{}{
		"vault_url":     "https://myvault.vault.azure.net/",
		"client_secret": testSecret(t, "static-secret"),
	}
	cfg, err := azureKVFactoryConfig(settings)
	require.NoError(t, err)
	require.NotNil(t, cfg.ClientSecret)

	settings["credential_source"] = &noSource{name: "azure"}
	cfg, err = azureKVFactoryConfig(settings)
	require.NoError(t, err)
	require.Nil(t, cfg.ClientSecret)
	require.NoError(t, cfg.Validate())
}
