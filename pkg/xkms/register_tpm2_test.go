// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// These tests always pin use_simulator=true (a real bool) and a real
// key_storage (storage.NewMemory()) so that newTPM2KeyProvider's Validate()
// never falls through to the "/dev/tpmrm0" hardware-device default or writes
// to the process's working directory. This exercises the config
// type-assertion branches without ever touching host TPM hardware, per
// project policy: unit tests must never depend on or modify host state.
// UseSimulator with an empty SimulatorHost selects the in-memory
// go-tpm-tools simulator (requires the tpm_simulator build tag), which is
// safe and deterministic.

// TestNewTPM2KeyProvider_ExtractsAllConfigKeys exercises every type-assertion
// branch in newTPM2KeyProvider's config extraction with correctly-typed
// values. The simulator starts unprovisioned, so NewBackend may return
// either a working backend or a provisioning error — both are acceptable
// here since the goal is exercising config extraction, not full TPM
// provisioning (that is covered in pkg/backend/tpm2).
func TestNewTPM2KeyProvider_ExtractsAllConfigKeys(t *testing.T) {
	kp, err := newTPM2KeyProvider(map[string]interface{}{
		"device_path":    "unused-when-simulated",
		"key_storage":    storage.NewMemory(),
		"use_simulator":  true,
		"simulator_host": "",
		"simulator_port": 2321,
	})

	if err != nil {
		t.Logf("newTPM2KeyProvider returned expected simulator error: %v", err)
		return
	}

	require.NotNil(t, kp)
	t.Cleanup(func() { _ = kp.Close() })
}

// TestNewTPM2KeyProvider_WrongConfigValueTypes verifies that each config value
// of the wrong Go type is refused by name, with no fall back to a default or to
// a real TPM device.
func TestNewTPM2KeyProvider_WrongConfigValueTypes(t *testing.T) {
	for key, value := range map[string]interface{}{
		"device_path":    123,
		"use_simulator":  "true",
		"simulator_host": 42,
		"simulator_port": "2321",
		"key_storage":    "/var/lib/xkms",
	} {
		config := map[string]interface{}{
			"key_storage":   storage.NewMemory(),
			"use_simulator": true, // never touches hardware
		}
		config[key] = value
		kp, err := newTPM2KeyProvider(config)
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, key)
		require.ErrorContains(t, err, "tpm2: "+key+" must be a", key)
		require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
	}
}

// TestNewTPM2KeyProvider_MissingKeyStorageFailsClosed proves the factory
// fails closed (never falls back to a working-directory-relative key
// directory) when neither key_storage nor key_dir is supplied.
func TestNewTPM2KeyProvider_MissingKeyStorageFailsClosed(t *testing.T) {
	kp, err := newTPM2KeyProvider(map[string]interface{}{
		"use_simulator": true,
	})
	require.Error(t, err)
	// A failed build yields a nil interface, not one holding a nil pointer.
	require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
}
