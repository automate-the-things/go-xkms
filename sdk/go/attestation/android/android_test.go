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

package android

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/android"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if SecurityLevelSoftware != android.SecurityLevelSoftware {
		t.Error("SecurityLevelSoftware is not pkg/attestation/android.SecurityLevelSoftware")
	}
	if SecurityLevelStrongBox != android.SecurityLevelStrongBox {
		t.Error("SecurityLevelStrongBox is not pkg/attestation/android.SecurityLevelStrongBox")
	}
	if SecurityLevelTrustedEnvironment != android.SecurityLevelTrustedEnvironment {
		t.Error("SecurityLevelTrustedEnvironment is not pkg/attestation/android.SecurityLevelTrustedEnvironment")
	}
	if ErrNonceMismatch != android.ErrNonceMismatch {
		t.Error("ErrNonceMismatch is not pkg/attestation/android.ErrNonceMismatch")
	}
	if reflect.TypeFor[SecurityLevel]() != reflect.TypeFor[android.SecurityLevel]() {
		t.Error("SecurityLevel is not pkg/attestation/android.SecurityLevel")
	}
	if reflect.TypeFor[StatusList]() != reflect.TypeFor[android.StatusList]() {
		t.Error("StatusList is not pkg/attestation/android.StatusList")
	}
}
