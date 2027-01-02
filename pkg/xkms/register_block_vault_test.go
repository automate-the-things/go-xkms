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

//go:build vault

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/vault"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendVault,
		newBlock: func() interface{} { return &config.VaultConfig{} },
		doc: `
enabled: true
address: https://vault.example.com:8200
token: env://TOKEN
namespace: team
mount_path: transit-xkms
`,
		host:    map[string]interface{}{"key_storage": testKeyStorage, "cert_storage": testCertStorage},
		secrets: []string{"token"},
		want: func(t *testing.T, block interface{}) interface{} {
			b := block.(*config.VaultConfig)
			transit := b.MountPath
			if transit == "" {
				transit = "transit"
			}
			return &vault.Config{
				Address:     b.Address,
				Token:       plaintext(t, b.Token),
				TransitPath: transit,
				Namespace:   b.Namespace,
				KeyStorage:  testKeyStorage,
				CertStorage: testCertStorage,
			}
		},
		more: map[string]interface{}{
			"tls_ca_file": "ca.pem", "tls_ca_path": "ca", "tls_cert_file": "cert.pem", "tls_key_file": "key.pem",
		},
		addMore: func(_ *testing.T, want interface{}, _ map[string]interface{}) {
			w := want.(*vault.Config)
			w.TLSCAFile, w.TLSCAPath, w.TLSCertFile, w.TLSKeyFile = "ca.pem", "ca", "cert.pem", "key.pem"
		},
	})
}
