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

//go:build frost

package xkms_test

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/frost"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func init() {
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	if err != nil {
		panic(err)
	}
	secretBackend := provider.(types.SealingKeyProvider)
	blockCases = append(blockCases, blockCase{
		backend:  xkms.BackendFROST,
		newBlock: func() interface{} { return &config.FrostConfig{} },
		doc: `
enabled: true
secret_backend: software
algorithm: FROST-P256-SHA256
default_threshold: 4
default_total: 6
`,
		least: "secret_backend: software",
		host:  map[string]interface{}{"secret_backend_provider": secretBackend, "daos": testDAOs},
		want: func(_ *testing.T, block interface{}) interface{} {
			b := block.(*config.FrostConfig)
			want := &frost.Config{
				DAOs:                    testDAOs,
				SecretBackend:           secretBackend,
				SecretSealKeyAttributes: frost.AsymmetricSecretSealKeyAttributes(types.StoreSoftware),
				Algorithm:               types.FrostAlgorithm(b.Algorithm),
				DefaultThreshold:        b.DefaultThreshold,
				DefaultTotal:            b.DefaultTotal,
				EnableNonceTracking:     true,
			}
			want.SetDefaults() // as frost.NewBackend does with the daemon's
			return want
		},
		more: map[string]interface{}{"participant_id": 5, "allow_plaintext_keys": true},
		addMore: func(_ *testing.T, want interface{}, _ map[string]interface{}) {
			want.(*frost.Config).ParticipantID = 5
		},
	})
}
