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

package pintpm2

import (
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// TestTPM2Backend_FailedSRKProbeIsNotAnUnsetPIN: a store whose SRK handle
// cannot be read reports that fault from VerifyUserPIN and ChangeUserPIN,
// never ErrPINNotSet, which would send the caller to set a PIN on a TPM that
// already holds one (#3348 finding 10).
func TestTPM2Backend_FailedSRKProbeIsNotAnUnsetPIN(t *testing.T) {
	const pin = "operator-pin"
	fault := errors.New("TPM_RC_FAILURE: transport read failed")
	mock := newMockPlatformAuth(pin, false)
	mock.provisionedErr = fault
	b := NewTPM2Backend(mock)
	defer b.Close()

	for i := 0; i < 2; i++ {
		err := b.VerifyUserPIN(pin)
		if !errors.Is(err, fault) || errors.Is(err, qrdbsdk.ErrPINNotSet) {
			t.Fatalf("VerifyUserPIN #%d = %v, want the probe fault", i, err)
		}
		err = b.ChangeUserPIN(pin, "next-pin")
		if !errors.Is(err, fault) || errors.Is(err, qrdbsdk.ErrPINNotSet) {
			t.Fatalf("ChangeUserPIN #%d = %v, want the probe fault", i, err)
		}
	}
	if n := mock.verifyCalls.Load() + mock.changeCalls.Load(); n != 0 {
		t.Fatalf("store reached %d times past a failed probe", n)
	}
}
