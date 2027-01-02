//go:build gcpkms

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
)

func init() {
	FactoryConfigs[BackendGCPKMS] = func(c map[string]interface{}) (interface{}, error) { return gcpKMSFactoryConfig(c) }
	cloudFactoryCases = append(cloudFactoryCases, cloudFactoryCase{
		backend:  BackendGCPKMS,
		settings: map[string]interface{}{"project_id": "p", "location": "global", "key_ring": "r"},
		build: func(settings map[string]interface{}) (cloudFactoryConfig, error) {
			cfg, err := gcpKMSFactoryConfig(settings)
			if err != nil {
				return cloudFactoryConfig{}, err
			}
			return cloudFactoryConfig{validate: cfg.Validate, keyStorage: cfg.KeyStorage, certStorage: cfg.CertStorage}, nil
		},
	})
}

// A config gcpkms.NewBackend rejects yields a nil interface, not one holding
// a nil pointer.
func TestNewGCPKMSKeyProvider_InvalidConfigReturnsNil(t *testing.T) {
	kp, err := newGCPKMSKeyProvider(map[string]interface{}{})
	require.Error(t, err)
	require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
}
