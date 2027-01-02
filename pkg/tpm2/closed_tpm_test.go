package tpm2

import (
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forEachClosedTPM runs check on a TPM2 that was closed, once with a transport
// of the caller's and once with one the TPM2 opened itself.
func forEachClosedTPM(t *testing.T, check func(t *testing.T, tpm *TPM2)) {
	t.Helper()
	for name, open := range map[string]func(*TPM2){
		"supplied by the caller": func(tpm *TPM2) { tpm.callerTransport = true },
		"opened here":            func(tpm *TPM2) { tpm.conn = &closeRecorder{} },
	} {
		t.Run(name, func(t *testing.T) {
			tpm := bareTPM(fullProfileDevice())
			open(tpm)
			require.NoError(t, tpm.Close())
			check(t, tpm)
		})
	}
}

// TestClearForReprovision_ClosedTPM: a missing transport is not a refused
// hierarchy, so no clear is requested from the firmware.
func TestClearForReprovision_ClosedTPM(t *testing.T) {
	forEachClosedTPM(t, func(t *testing.T, tpm *TPM2) {
		orig := ppiRequestWriter
		t.Cleanup(func() { ppiRequestWriter = orig })
		requests := 0
		ppiRequestWriter = func(string, []byte, os.FileMode) error {
			requests++
			return nil
		}

		reboot, err := tpm.ClearForReprovision()
		assert.ErrorIs(t, err, ErrTransportNotInitialized)
		assert.False(t, reboot)
		assert.Zero(t, requests, "a clear was requested from the firmware")
	})
}

// factoryResets are the two functions that share one reset.
var factoryResets = map[string]func(*TPM2, []byte) error{
	"FactoryReset":          (*TPM2).FactoryReset,
	"FactoryResetWithClear": (*TPM2).FactoryResetWithClear,
}

// TestFactoryReset_ClosedTPM: a reset that reached no TPM did not succeed.
func TestFactoryReset_ClosedTPM(t *testing.T) {
	for name, reset := range factoryResets {
		t.Run(name, func(t *testing.T) {
			forEachClosedTPM(t, func(t *testing.T, tpm *TPM2) {
				err := reset(tpm, nil)
				assert.ErrorIs(t, err, ErrTransportNotInitialized)
				assert.ErrorIs(t, err, ErrFactoryReset)
			})
		})
	}
}

// TestFactoryReset_ReportsARefusedRead: a list of persistent handles and an NV
// index the TPM does not read are failures, an NV index it does not have is
// none.
func TestFactoryReset_ReportsARefusedRead(t *testing.T) {
	const refused, absent = tpm2.TPMRC(0x101), tpm2.TPMRC(0x18b) // TPM_RC_FAILURE, TPM_RC_HANDLE
	for name, tc := range map[string]struct {
		fail map[tpm2.TPMCC]tpm2.TPMRC
		want string
	}{
		"handles refused": {
			fail: map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCGetCapability: refused, tpm2.TPMCCNVReadPublic: absent},
			want: "enumerate persistent handles",
		},
		"NV read refused": {
			fail: map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCNVReadPublic: refused},
			want: "read NV 0x01C90001",
		},
		"NV absent": {fail: map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCNVReadPublic: absent}},
	} {
		t.Run(name, func(t *testing.T) {
			device := fullProfileDevice()
			device.fail = tc.fail
			err := bareTPM(device).FactoryReset(nil)
			if tc.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, ErrFactoryReset)
			assert.ErrorIs(t, err, refused)
			assert.ErrorContains(t, err, tc.want)
		})
	}
}

// TestPropertyReads_ClosedTPM: a closed TPM has no properties and no
// provisioning state, which is an error and not an empty answer.
func TestPropertyReads_ClosedTPM(t *testing.T) {
	forEachClosedTPM(t, func(t *testing.T, tpm *TPM2) {
		props, err := tpm.FixedProperties()
		assert.ErrorIs(t, err, ErrTransportNotInitialized)
		assert.Nil(t, props)

		state, err := tpm.State()
		assert.ErrorIs(t, err, ErrTransportNotInitialized)
		assert.ErrorIs(t, err, ErrProvisioningStateRead)
		assert.Nil(t, state)
	})
}

// TestFixedProperties_RefusedReadIsPartial: a property the TPM does not answer
// is left empty and is no error.
func TestFixedProperties_RefusedReadIsPartial(t *testing.T) {
	device := fullProfileDevice()
	device.fail = map[tpm2.TPMCC]tpm2.TPMRC{tpm2.TPMCCGetCapability: 0x1c4} // TPM_RC_VALUE, parameter 1

	props, err := bareTPM(device).FixedProperties()
	require.NoError(t, err)
	assert.Zero(t, props.MaxAuthFail)
}
