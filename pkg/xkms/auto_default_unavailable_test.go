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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestAutoInitialize_UnregisteredDefaultBackendFails proves that a
// DefaultBackend naming a backend no adapter registered fails closed instead
// of falling back to software.
func TestAutoInitialize_UnregisteredDefaultBackendFails(t *testing.T) {
	t.Cleanup(func() { Reset() })

	const name = BackendType("avr")
	_, registered := GetBackendFactory(name)
	require.False(t, registered, "avr must not be registered in this package's tests")

	err := AutoInitialize(&AutoConfig{DefaultBackend: string(name)})
	require.ErrorIs(t, err, ErrFeatureNotCompiled)
	assert.False(t, IsInitialized())
}

// TestAutoInitialize_DefaultBackendFactoryFailureFails covers a configured
// default whose factory is registered but fails, as an external device
// adapter does when its device is absent: startup must stop with that error
// instead of falling back to software keys.
func TestAutoInitialize_DefaultBackendFactoryFailureFails(t *testing.T) {
	name := uniqueExternalBackend("xkms-ext-absent")
	forgetBackendAfterTest(t, name)
	deviceErr := errors.New("device /dev/ttyACM0 not present")
	require.NoError(t, RegisterExternalBackend(ExternalBackend{
		Type: name,
		Factory: func(map[string]interface{}) (types.KeyProvider, error) {
			return nil, deviceErr
		},
	}))

	Reset()
	err := AutoInitialize(&AutoConfig{DefaultBackend: string(name)})
	require.ErrorIs(t, err, ErrDefaultBackendNotFound)
	require.ErrorIs(t, err, deviceErr)
	assert.Contains(t, err.Error(), string(name))
	assert.False(t, IsInitialized())
}
