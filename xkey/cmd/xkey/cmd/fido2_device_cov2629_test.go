//go:build ble

package cmd

import (
	"errors"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/phone"
)

func TestCreateFIDO2PhoneKeyBackend_ValidRecordFailsAtThePhoneConnection(t *testing.T) {
	c704gPairDevices(t, "", PairedDevice{
		Name:                 "Pixel",
		Address:              "11:22:33:44:55:66",
		NoisePublicKey:       validNoisePublicKeyForTest(t),
		LocalNoisePrivateKey: validLocalNoisePrivateKeyForTest(t),
	})

	backend, err := createFIDO2PhoneKeyBackend(&FIDO2Config{PhoneDevice: "Pixel"}, quietTestLogger())

	assert.Nil(t, backend)
	require.ErrorIs(t, err, ErrFIDO2DeviceBackendCreationFailed)
	assert.NotErrorIs(t, err, phone.ErrInvalidDeviceFingerprint)
	if !errors.Is(err, phone.ErrBLEUnavailable) {
		assert.Contains(t, err.Error(), "phone connection failed")
	}
}

func TestRunDeviceScan_InvalidTimeoutIsRefused(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}
	cmd.Flags().String("timeout", "", "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "not-a-duration"))

	require.Error(t, runDeviceScan(cmd, nil))
}

func TestRunDeviceScan_FailsWithoutABluetoothStack(t *testing.T) {
	cmd := &cobra.Command{Use: "scan"}
	cmd.Flags().Duration("timeout", 0, "")
	require.NoError(t, setFlagForTest(t, cmd.Flags(), "timeout", "50ms"))

	err := runDeviceScan(cmd, nil)
	require.Error(t, err)
	if !assert.ErrorIs(t, err, ErrDeviceBLEUnavailable) {
		assert.Contains(t, err.Error(), "Bluetooth")
	}
}
