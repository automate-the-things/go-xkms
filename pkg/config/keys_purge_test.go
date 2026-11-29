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

package config

import (
	"testing"
	"time"
)

// TestLoad_KeysPurgeInterval proves keys.purge_interval defaults to
// DefaultKeyPurgeInterval and the environment can set or disable it.
func TestLoad_KeysPurgeInterval(t *testing.T) {
	t.Run("defaults layer", func(t *testing.T) {
		cfg, err := Load(writeServerConfig(t, ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Keys.PurgeInterval != DefaultKeyPurgeInterval {
			t.Fatalf("Keys.PurgeInterval = %v, want %v", cfg.Keys.PurgeInterval, DefaultKeyPurgeInterval)
		}
	})

	t.Run("environment sets it", func(t *testing.T) {
		t.Setenv("XKMS_KEYS_PURGE_INTERVAL", "5m")
		cfg, err := Load(writeServerConfig(t, ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Keys.PurgeInterval != 5*time.Minute {
			t.Fatalf("Keys.PurgeInterval = %v, want 5m", cfg.Keys.PurgeInterval)
		}
	})

	t.Run("zero disables it", func(t *testing.T) {
		t.Setenv("XKMS_KEYS_PURGE_INTERVAL", "0s")
		cfg, err := Load(writeServerConfig(t, ""))
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.Keys.PurgeInterval != 0 {
			t.Fatalf("Keys.PurgeInterval = %v, want 0", cfg.Keys.PurgeInterval)
		}
	})
}
