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
	"os"
	"os/exec"
	"sync/atomic"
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

// avrExternalProbeEnv marks the child process of
// TestRegisterExternalBackend_AVRNameIsClaimable. A type registration cannot
// be undone, so the literal "avr" is claimed only in that child, and the
// other tests of this binary keep seeing it unregistered.
const avrExternalProbeEnv = "XKMS_TEST_AVR_EXTERNAL_PROBE"

// TestRegisterExternalBackend_AVRNameIsClaimable guards the external-adapter
// seam of docs/SPEC.md: trusted-firmware registers its AVR adapter under the
// name "avr", so no built-in may claim that name, and an "avr" key ID must
// resolve to the adapter once it is registered and configured as default.
func TestRegisterExternalBackend_AVRNameIsClaimable(t *testing.T) {
	if os.Getenv(avrExternalProbeEnv) != "1" {
		binary, err := os.Executable()
		require.NoError(t, err, "the test binary must be locatable to re-execute it")
		probe := exec.Command(binary, "-test.run=^"+t.Name()+"$", "-test.count=1")
		probe.Env = append(os.Environ(), avrExternalProbeEnv+"=1")
		output, err := probe.CombinedOutput()
		require.NoError(t, err, "the child process must register and use the avr adapter:\n%s", output)
		return
	}

	const name = BackendType("avr")
	forgetBackendAfterTest(t, name)
	var seen atomic.Pointer[map[string]interface{}]
	require.NoError(t, RegisterExternalBackend(ExternalBackend{
		Type:    name,
		Factory: newExternalFactory(name, &seen),
	}))
	assert.True(t, name.IsValid())

	Reset()
	require.NoError(t, AutoInitialize(&AutoConfig{DefaultBackend: string(name)}))
	require.NotNil(t, seen.Load(), "AutoInitialize did not construct the avr adapter")

	def, err := DefaultBackend()
	require.NoError(t, err)
	assert.Equal(t, types.StoreType(name), def.Type())

	attrs, err := ParseKeyIDToAttributes("avr:signing:ecdsa-p256:fw-identity")
	require.NoError(t, err)
	assert.Equal(t, types.StoreType(name), attrs.StoreType)
	assert.Equal(t, string(name), attrs.Backend)

	b, err := GetBackend(attrs.Backend)
	require.NoError(t, err)
	assert.Equal(t, types.StoreType(name), b.Type())
}
