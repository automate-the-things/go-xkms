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

package pintpm2

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// TestTPM2Backend_RebindVoidsEveryBackendOverTheProvider: two backends over
// one provider (the store's own and one the PIN selector built) each confirm
// the PIN. When the provider moves its credential generation, as a rebind
// onto another TPM does, neither keeps accepting the old hash nor reports the
// PIN set while the provider's auth is not ready (#3348 finding 1).
func TestTPM2Backend_RebindVoidsEveryBackendOverTheProvider(t *testing.T) {
	const pin = "operator-pin"
	mock := newMockPlatformAuth(pin, true)
	own, selected := NewTPM2Backend(mock), NewTPM2Backend(mock)
	defer own.Close()
	defer selected.Close()
	for _, b := range []*TPM2Backend{own, selected} {
		if err := b.VerifyUserPIN(pin); err != nil {
			t.Fatalf("VerifyUserPIN: %v", err)
		}
	}

	mock.gen.Add(1)
	mock.authReady.Store(false)
	for name, b := range map[string]*TPM2Backend{"own": own, "selected": selected} {
		if b.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(pin)) {
			t.Errorf("%s backend accepts the FIDO2 hash confirmed before the rebind", name)
		}
		if b.UserPINSet() {
			t.Errorf("%s backend reports the PIN set before it is verified again", name)
		}
	}

	if err := selected.VerifyUserPIN(pin); err != nil {
		t.Fatalf("VerifyUserPIN after the rebind: %v", err)
	}
	if !selected.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(pin)) {
		t.Fatal("a PIN verified again is not accepted")
	}
}

// TestTPM2Backend_ChangeThroughAnotherBackendVoidsTheHash: a PIN changed
// through one backend is no longer accepted by another backend over the same
// provider that cached its hash (#3348 finding 1).
func TestTPM2Backend_ChangeThroughAnotherBackendVoidsTheHash(t *testing.T) {
	const oldPIN, newPIN = "operator-pin", "replacement-pin"
	mock := newMockPlatformAuth(oldPIN, true)
	own, selected := NewTPM2Backend(mock), NewTPM2Backend(mock)
	defer own.Close()
	defer selected.Close()
	if err := selected.VerifyUserPIN(oldPIN); err != nil {
		t.Fatalf("VerifyUserPIN: %v", err)
	}
	if err := own.ChangeUserPIN(oldPIN, newPIN); err != nil {
		t.Fatalf("ChangeUserPIN: %v", err)
	}
	if selected.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(oldPIN)) {
		t.Fatal("a backend accepts a PIN changed through another backend")
	}
	if !own.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(newPIN)) {
		t.Fatal("the backend that changed the PIN does not accept the new one")
	}
}

// TestTPM2Backend_VerifyRacingAChangeKeepsTheNewHash: a verification of the
// old PIN that the TPM answered before a change, but that publishes after the
// change cached the new PIN, does not restore the revoked hash (#3348
// finding 2).
func TestTPM2Backend_VerifyRacingAChangeKeepsTheNewHash(t *testing.T) {
	const oldPIN, newPIN = "operator-pin", "replacement-pin"
	mock := newMockPlatformAuth(oldPIN, true)
	b := NewTPM2Backend(mock)
	defer b.Close()

	var changeErr error
	mock.afterVerify = func() { changeErr = b.ChangeUserPIN(oldPIN, newPIN) }
	if err := b.VerifyUserPIN(oldPIN); err != nil {
		t.Fatalf("VerifyUserPIN: %v", err)
	}
	if changeErr != nil {
		t.Fatalf("ChangeUserPIN: %v", changeErr)
	}
	if b.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(oldPIN)) {
		t.Fatal("the revoked PIN's hash is accepted after a racing verification")
	}
	if !b.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(newPIN)) {
		t.Fatal("the new PIN's hash is rejected after a racing verification")
	}
}

// TestTPM2Backend_ChangesRacingThroughTwoBackends: when a second change moves
// the PIN on after the first backend's change, the first backend does not
// publish the PIN it installed, which is no longer the credential.
func TestTPM2Backend_ChangesRacingThroughTwoBackends(t *testing.T) {
	const a, b2, c = "first-pin-1", "second-pin-2", "third-pin-3"
	mock := newMockPlatformAuth(a, true)
	first, second := NewTPM2Backend(mock), NewTPM2Backend(mock)
	defer first.Close()
	defer second.Close()

	// The first backend's hash is bound to the generation its change made;
	// the second change advances past it.
	if err := first.ChangeUserPIN(a, b2); err != nil {
		t.Fatalf("ChangeUserPIN: %v", err)
	}
	if err := second.ChangeUserPIN(b2, c); err != nil {
		t.Fatalf("ChangeUserPIN: %v", err)
	}
	if first.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(b2)) {
		t.Fatal("a backend accepts the PIN it installed after another backend changed it")
	}
	if !second.VerifyFIDO2Hash(qrdbsdk.ComputeFIDO2PINHash(c)) {
		t.Fatal("the current PIN is rejected")
	}
}
