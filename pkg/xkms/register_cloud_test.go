//go:build awskms || gcpkms || azurekv || vault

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
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// cloudFactoryConfig is what a cloud factory built from its settings map.
type cloudFactoryConfig struct {
	validate    func() error
	keyStorage  storage.Backend
	certStorage storage.Backend
}

// cloudFactoryCase is one cloud backend's entry in cloudFactoryCases.
type cloudFactoryCase struct {
	backend  BackendType
	settings map[string]interface{}
	build    func(settings map[string]interface{}) (cloudFactoryConfig, error)
}

// cloudFactoryCases holds the cloud backends this test binary was built with;
// each backend's tagged test file adds its own.
var cloudFactoryCases []cloudFactoryCase

// TestCloudFactories_ConfigPassesValidate proves the settings AutoInitialize
// hands each cloud factory give a configuration the backend's constructor
// accepts, and that the factory uses the storages it was given.
func TestCloudFactories_ConfigPassesValidate(t *testing.T) {
	for _, tc := range cloudFactoryCases {
		build := func(t *testing.T, config *AutoConfig) (map[string]interface{}, cloudFactoryConfig) {
			t.Helper()
			settings, err := resolveBackendConfig(config, tc.backend)
			require.NoError(t, err)
			cfg, err := tc.build(settings)
			require.NoError(t, err)
			require.NoError(t, cfg.validate())
			return settings, cfg
		}

		t.Run(string(tc.backend)+"/datastore", func(t *testing.T) {
			settings, cfg := build(t, &AutoConfig{
				Datastore:      storage.New(),
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: tc.settings},
			})
			require.Same(t, settings["key_storage"], cfg.keyStorage)
			require.Same(t, settings["cert_storage"], cfg.certStorage)
		})

		t.Run(string(tc.backend)+"/caller storage", func(t *testing.T) {
			keys, certs := storage.New(), storage.New()
			own := maps.Clone(tc.settings)
			own["key_storage"], own["cert_storage"] = keys, certs
			_, cfg := build(t, &AutoConfig{
				Datastore:      storage.New(),
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: own},
			})
			require.Same(t, keys, cfg.keyStorage)
			require.Same(t, certs, cfg.certStorage)
		})

		t.Run(string(tc.backend)+"/no datastore", func(t *testing.T) {
			build(t, &AutoConfig{
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: tc.settings},
			})
		})
	}
}
