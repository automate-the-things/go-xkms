package continuous

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// formatRefusal returns err when the appraiser refused the evidence format
// itself, a *format.Error, and nil for any other failure. No evidence a device
// sends can satisfy an appraiser that has no format for it, so Reattest hands
// this failure to its caller; the others are the device's verdict alone.
func formatRefusal(err error) error {
	if _, ok := errors.AsType[*format.Error](err); ok {
		return err
	}
	return nil
}
