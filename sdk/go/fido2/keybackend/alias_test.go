// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package keybackend

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator/keybackend"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if AttestationCertificateOU != keybackend.AttestationCertificateOU {
		t.Error("AttestationCertificateOU is not keybackend.AttestationCertificateOU")
	}
	if !OIDFIDOGenCEAAGUID.Equal(keybackend.OIDFIDOGenCEAAGUID) {
		t.Error("OIDFIDOGenCEAAGUID is not keybackend.OIDFIDOGenCEAAGUID")
	}
	if ErrAttestationAAGUIDMismatch != keybackend.ErrAttestationAAGUIDMismatch {
		t.Error("ErrAttestationAAGUIDMismatch is not keybackend.ErrAttestationAAGUIDMismatch")
	}
	if ErrAttestationCertInvalid != keybackend.ErrAttestationCertInvalid {
		t.Error("ErrAttestationCertInvalid is not keybackend.ErrAttestationCertInvalid")
	}
	if reflect.ValueOf(MarshalAAGUIDExtensionValue).Pointer() != reflect.ValueOf(keybackend.MarshalAAGUIDExtensionValue).Pointer() {
		t.Error("MarshalAAGUIDExtensionValue is not keybackend.MarshalAAGUIDExtensionValue")
	}
}
