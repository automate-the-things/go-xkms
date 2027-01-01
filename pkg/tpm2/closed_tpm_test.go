package tpm2

import (
	"os"
	"testing"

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
