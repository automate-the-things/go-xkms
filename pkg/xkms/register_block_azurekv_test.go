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

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendAzureKV,
		newBlock: func() interface{} { return &config.AzureKVConfig{} },
		doc: `
enabled: true
vault_url: https://vault.example.com
tenant_id: tenant
client_id: client
client_secret: env://CLIENT_SECRET
allow_local_vault_url: true
credential_source: instance
`,
		host:    map[string]interface{}{"key_storage": testKeyStorage, "cert_storage": testCertStorage},
		secrets: []string{"client_secret"},
		want: func(_ *testing.T, block interface{}) interface{} {
			b := block.(*config.AzureKVConfig)
			return &azurekv.Config{
				VaultURL:           b.VaultURL,
				TenantID:           b.TenantID,
				ClientID:           b.ClientID,
				ClientSecret:       b.ClientSecret,
				AllowLocalVaultURL: b.AllowLocalVaultURL,
				KeyStorage:         testKeyStorage,
				CertStorage:        testCertStorage,
			}
		},
	})
}
