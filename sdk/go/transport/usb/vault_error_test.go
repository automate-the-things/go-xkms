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

package usb

import (
	"errors"
	"fmt"
	"reflect"
	"testing"

	pkgusb "github.com/jeremyhahn/go-xkms/pkg/api/transport/usb"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TestVaultErrorIsTheTransportType pins that an SDK consumer can match the
// phone's vault refusal the transport returns with errors.As on the SDK
// name, and read its code through the SDK's pairingproto.
func TestVaultErrorIsTheTransportType(t *testing.T) {
	if reflect.TypeOf(VaultError{}) != reflect.TypeOf(pkgusb.VaultError{}) {
		t.Fatal("usb.VaultError is not pkg/api/transport/usb.VaultError")
	}

	returned := fmt.Errorf("unlock: %w", &pkgusb.VaultError{
		Code:    pairingproto.ErrorCodeVaultLocked,
		Message: "locked",
	})

	var vaultErr *VaultError
	if !errors.As(returned, &vaultErr) {
		t.Fatal("errors.As does not match the transport's error to *usb.VaultError")
	}
	if vaultErr.Code != pairingproto.ErrorCodeVaultLocked || vaultErr.Message != "locked" {
		t.Fatalf("VaultError = %+v, want the transport's code and message", vaultErr)
	}
	if !errors.Is(returned, pairingproto.ErrVaultLocked) {
		t.Fatal("the transport's error does not match pairingproto.ErrVaultLocked")
	}
	if !errors.Is(returned, ErrRequestFailed) {
		t.Fatal("the transport's error does not match usb.ErrRequestFailed")
	}
	code, ok := pairingproto.VaultErrorCode(returned)
	if !ok || code != pairingproto.ErrorCodeVaultLocked {
		t.Fatalf("VaultErrorCode = %d, %v; want %d, true", code, ok, pairingproto.ErrorCodeVaultLocked)
	}
}
