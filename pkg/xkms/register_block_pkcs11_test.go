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

//go:build pkcs11

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendPKCS11,
		newBlock: func() interface{} { return &config.PKCS11Config{} },
		doc: `
enabled: true
library: /usr/lib/softhsm/libsofthsm2.so
token: xkms
pin: env://PIN
`,
		host:    map[string]interface{}{"key_storage": testKeyStorage, "cert_storage": testCertStorage},
		secrets: []string{"pin", "so_pin"},
		want: func(_ *testing.T, block interface{}) interface{} {
			b := block.(*config.PKCS11Config)
			return &pkcs11.Config{
				CN:          "pkcs11-backend",
				Library:     b.Library,
				TokenLabel:  b.Token,
				PIN:         b.Pin,
				KeyStorage:  testKeyStorage,
				CertStorage: testCertStorage,
			}
		},
		more: map[string]interface{}{"so_pin": nil, "config": "softhsm2.conf", "slot": 0, "key_dir": "memory"},
		addMore: func(_ *testing.T, want interface{}, config map[string]interface{}) {
			w := want.(*pkcs11.Config)
			w.SOPIN = config["so_pin"].(*types.SecretValue)
			w.LibraryConfig = "softhsm2.conf"
			w.Slot = new(int)
		},
	})
}
