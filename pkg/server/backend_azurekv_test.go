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

package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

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
