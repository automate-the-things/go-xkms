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

// stubAutoBackends replaces the backend registry for one test with a
// software and a tpm2 factory, and restores it and the keystore constructor
// at cleanup.
func stubAutoBackends(t *testing.T, software, tpm2 BackendFactory) {
	t.Helper()
	savedRegistry := backendRegistry.Load()
	savedFactories := backendFactories.Load()
	savedNew := newAutoKeystore
	t.Cleanup(func() {
		Reset()
		backendRegistry.Store(savedRegistry)
		backendFactories.Store(savedFactories)
		newAutoKeystore = savedNew
	})
	backendRegistry.Store(&map[BackendType]bool{BackendSoftware: true, BackendTPM2: true})
	backendFactories.Store(&map[BackendType]BackendFactory{
		BackendSoftware: software,
		BackendTPM2:     tpm2,
	})
	Reset()
}

// recordingFactory returns a factory that opens a closeRecordingProvider and
// stores it in *out.
func recordingFactory(bt BackendType, out **closeRecordingProvider) BackendFactory {
	return func(map[string]interface{}) (types.KeyProvider, error) {
		p := &closeRecordingProvider{mockKeyProvider: mockKeyProvider{providerType: types.BackendType(bt)}}
		*out = p
		return p, nil
	}
}

// failKeystoreFor makes the keystore constructor fail for one provider.
func failKeystoreFor(target *closeRecordingProvider, cause error) {
	real := newAutoKeystore
	newAutoKeystore = func(cfg *BackendConfig) (Backend, error) {
		if p, ok := cfg.Backend.(*closeRecordingProvider); ok && p == target {
			return nil, cause
		}
		return real(cfg)
	}
}

// TestAutoInitialize_DefaultBackendFactoryFailureFails covers a configured
// default whose factory is registered but fails, as a hardware backend does
// when its device is absent: startup must stop with that error instead of
// falling back to software keys, and close what it opened.
func TestAutoInitialize_DefaultBackendFactoryFailureFails(t *testing.T) {
	var software *closeRecordingProvider
	deviceErr := errors.New("device /dev/tpmrm0 not present")
	stubAutoBackends(t,
		recordingFactory(BackendSoftware, &software),
		func(map[string]interface{}) (types.KeyProvider, error) { return nil, deviceErr })

	err := AutoInitialize(&AutoConfig{DefaultBackend: string(BackendTPM2)})
	require.ErrorIs(t, err, ErrDefaultBackendNotFound)
	require.ErrorIs(t, err, deviceErr)
	assert.Contains(t, err.Error(), string(BackendTPM2))
	assert.False(t, IsInitialized(), "no default may resolve to software")
	if software != nil {
		assert.Equal(t, 1, software.closeCount(), "opened provider must be closed")
	}
}

// TestAutoInitialize_DefaultBackendKeystoreFailureFails covers a configured
// default whose factory succeeds but whose keystore cannot be built: startup
// stops with that error and closes every provider it opened.
func TestAutoInitialize_DefaultBackendKeystoreFailureFails(t *testing.T) {
	var software, tpm *closeRecordingProvider
	stubAutoBackends(t,
		recordingFactory(BackendSoftware, &software),
		func(cfg map[string]interface{}) (types.KeyProvider, error) {
			p, err := recordingFactory(BackendTPM2, &tpm)(cfg)
			failKeystoreFor(tpm, errKeystoreStub)
			return p, err
		})

	err := AutoInitialize(&AutoConfig{DefaultBackend: string(BackendTPM2)})
	require.ErrorIs(t, err, ErrDefaultBackendNotFound)
	require.ErrorIs(t, err, errKeystoreStub)
	assert.False(t, IsInitialized(), "no default may resolve to software")
	require.NotNil(t, tpm)
	assert.Equal(t, 1, tpm.closeCount(), "default provider must be closed")
	if software != nil {
		assert.Equal(t, 1, software.closeCount(), "opened provider must be closed")
	}
}

// TestAutoInitialize_NonDefaultKeystoreFailureIsSkippedAndClosed covers a
// backend that is not the configured default: its keystore failure is
// skipped, startup succeeds on the default, and the skipped provider is
// closed at once rather than left open.
func TestAutoInitialize_NonDefaultKeystoreFailureIsSkippedAndClosed(t *testing.T) {
	var software, tpm *closeRecordingProvider
	stubAutoBackends(t,
		recordingFactory(BackendSoftware, &software),
		func(cfg map[string]interface{}) (types.KeyProvider, error) {
			p, err := recordingFactory(BackendTPM2, &tpm)(cfg)
			failKeystoreFor(tpm, errKeystoreStub)
			return p, err
		})

	require.NoError(t, AutoInitialize(&AutoConfig{DefaultBackend: string(BackendSoftware)}))
	assert.True(t, IsInitialized())
	require.NotNil(t, tpm)
	assert.Equal(t, 1, tpm.closeCount(), "skipped provider must be closed")
	require.NotNil(t, software)
	assert.Equal(t, 0, software.closeCount(), "the serving provider stays open")
}

var errKeystoreStub = errors.New("keystore construction failed")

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
