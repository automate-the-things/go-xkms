//go:build tpm_simulator

package tpm2

import (
	"testing"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leavingDevice answers left commands, then is gone.
type leavingDevice struct {
	transport.TPM
	left int
	gone bool // a command found it gone
}

func (d *leavingDevice) Send(cmd []byte) ([]byte, error) {
	if d.left == 0 {
		d.gone = true
		return nil, ErrTransportNotInitialized
	}
	d.left--
	return d.TPM.Send(cmd)
}

// TestFactoryReset_TransportLostOnTheWay: whichever command finds the
// transport gone, the reset reports it. Every attempt gets one command
// further, and the last one finishes the reset.
func TestFactoryReset_TransportLostOnTheWay(t *testing.T) {
	for name, reset := range factoryResets {
		t.Run(name, func(t *testing.T) {
			h := newSimHarness(t, nil)
			for _, index := range platformCertIndices {
				require.NoError(t, h.TPM.writeCertToNVRAM(index, nil, []byte("certificate")))
			}
			live := h.TPM.transport.(*liveTransport)
			inner := live.inner
			defer func() { live.inner = inner }()

			for commands := range 200 {
				device := &leavingDevice{TPM: inner, left: commands}
				live.inner = device
				err := reset(h.TPM, nil)
				if !device.gone {
					require.NoError(t, err)
					require.Greater(t, commands, 4, "the reset sent its commands")
					return
				}
				assert.ErrorIs(t, err, ErrTransportNotInitialized, "gone after %d commands", commands)
			}
			t.Fatal("the reset never finished")
		})
	}
}
