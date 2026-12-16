//go:build ble

package cmd

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// pairedListenDevice saves one paired device with valid legacy plaintext keys.
func pairedListenDevice(t *testing.T) {
	t.Helper()
	isolateDeviceBarrierHome(t)
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		Devices: []PairedDevice{{
			Name:                 "Pixel",
			Address:              "11:22:33:44:55:66",
			NoisePublicKey:       validNoisePublicKeyForTest(t),
			LocalNoisePrivateKey: validLocalNoisePrivateKeyForTest(t),
		}},
	}))
}

// requireBLEUnavailableOrFailed asserts the command reached the BLE layer.
func requireBLEUnavailableOrFailed(t *testing.T, err error, failed error) {
	t.Helper()
	require.Error(t, err)
	if !errors.Is(err, ErrDeviceBLEUnavailable) && !errors.Is(err, failed) {
		t.Fatalf("error %v is neither ErrDeviceBLEUnavailable nor %v", err, failed)
	}
}

func TestRunDeviceListen_SoftwareModeReachesThePeripheral(t *testing.T) {
	pairedListenDevice(t)
	cmd := listenCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "software"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "50ms"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "name", "test-host"))

	err := runDeviceListen(cmd, nil)
	requireBLEUnavailableOrFailed(t, err, ErrDeviceListenFailed)
}

func TestRunDeviceListen_AutoModeFallsBackWithoutATPM(t *testing.T) {
	pairedListenDevice(t)
	cmd := listenCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "auto"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tpm-device", filepath.Join(t.TempDir(), "no-tpm")))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tpm-enrollment", "true"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "50ms"))

	err := runDeviceListen(cmd, nil)
	requireBLEUnavailableOrFailed(t, err, ErrDeviceListenFailed)
}

func TestRunDeviceListen_TPM2ModeRefusesWithoutATPM(t *testing.T) {
	pairedListenDevice(t)
	cmd := listenCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "attestation-mode", "tpm2"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "tpm-device", filepath.Join(t.TempDir(), "no-tpm")))

	err := runDeviceListen(cmd, nil)
	require.ErrorIs(t, err, ErrTPM2InitFailed)
}

func TestRunDeviceAttestDevice_ValidKeysReachTheTransport(t *testing.T) {
	pairedListenDevice(t)
	cmd := attestDeviceCommand(t)
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "force", "true"))
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "device", "Pixel"))

	err := runDeviceAttestDevice(cmd, nil)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrAttestDeviceVerifyFailed)
	require.NotErrorIs(t, err, ErrDeviceNotFound)
}
