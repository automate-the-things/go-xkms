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

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestAzureKVBackendConfig_PassesValidate proves the configuration xkmsd builds
// from backends.azurekv is one the backend's constructor accepts, with key
// metadata and the certificate storage Validate requires in separate
// namespaces of the shared storage.
func TestAzureKVBackendConfig_PassesValidate(t *testing.T) {
	ctx := context.Background()
	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.AzureKV = &config.AzureKVConfig{
		Enabled:  true,
		VaultURL: "https://myvault.vault.azure.net/",
	}
	shared := storage.New()
	s.setSharedStorage(shared)

	cfg, err := s.azureKVBackendConfig()
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	require.NoError(t, cfg.KeyStorage.Put(ctx, "id", []byte("key")))
	require.NoError(t, cfg.CertStorage.Put(ctx, "id", []byte("cert")))
	key, err := shared.Get(ctx, "azurekv/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("key"), key)
	cert, err := shared.Get(ctx, "azurekv-certs/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("cert"), cert)
}

// TestInitAzureKVBackend requires an enabled Azure Key Vault backend to come
// up from the server's own configuration. The backend refuses a configuration
// without key or certificate storage, so a storage the server does not pass
// stops xkmsd at start-up (go-xkms#3061). The backend asks for a credential
// only at its first request, so start-up needs none.
func TestInitAzureKVBackend(t *testing.T) {
	s := newMinimalServer(t, &config.Config{
		Backends: config.BackendsConfig{AzureKV: &config.AzureKVConfig{
			Enabled:  true,
			VaultURL: "https://test-vault.vault.azure.net/",
		}},
	})
	openInMemoryDatastore(t, s)
	s.keyProviders = map[string]types.KeyProvider{}

	require.NoError(t, s.initAzureKVBackend())
	require.Contains(t, s.keyProviders, "azurekv")
}
