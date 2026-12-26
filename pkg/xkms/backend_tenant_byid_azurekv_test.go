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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

func TestTenantScopedBackend_ByID_AzureKV(t *testing.T) {
	b, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://mock-vault.vault.azure.net",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, azurekv.NewMockKeyVaultClient(), azurekv.NewMockSecretsClient())
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	assertScopedByIDLookups(t, b, "azurekv:signing:rsa:")
}
