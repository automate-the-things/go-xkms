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

//go:build pkcs11

package pkcs11

import (
	"errors"
	"testing"

	"github.com/miekg/pkcs11"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

// TestSignInitError_MechanismInvalidIsAlgorithmRefusal checks that a token's
// CKR_MECHANISM_INVALID at SignInit reaches the caller as the shared
// algorithm refusal, with the Cryptoki result still reachable, while any
// other Cryptoki failure stays a plain signing error.
func TestSignInitError_MechanismInvalidIsAlgorithmRefusal(t *testing.T) {
	refused := signInitError("pkcs11: RSA PKCS1v15 SignInit", pkcs11.Error(pkcs11.CKR_MECHANISM_INVALID))
	if !errors.Is(refused, backend.ErrInvalidAlgorithm) {
		t.Errorf("CKR_MECHANISM_INVALID: err = %v, want backend.ErrInvalidAlgorithm", refused)
	}
	if !isCKR(refused, pkcs11.CKR_MECHANISM_INVALID) {
		t.Errorf("CKR_MECHANISM_INVALID: the Cryptoki result is not reachable in %v", refused)
	}

	other := signInitError("pkcs11: RSA PKCS1v15 SignInit", pkcs11.Error(pkcs11.CKR_KEY_HANDLE_INVALID))
	if errors.Is(other, backend.ErrInvalidAlgorithm) {
		t.Errorf("CKR_KEY_HANDLE_INVALID: err = %v, must not be an algorithm refusal", other)
	}
	if !isCKR(other, pkcs11.CKR_KEY_HANDLE_INVALID) {
		t.Errorf("CKR_KEY_HANDLE_INVALID: the Cryptoki result is not reachable in %v", other)
	}
}
