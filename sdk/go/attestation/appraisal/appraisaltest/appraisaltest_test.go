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

package appraisaltest

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if reflect.ValueOf(AndroidKeyAttestation).Pointer() != reflect.ValueOf(appraisaltest.AndroidKeyAttestation).Pointer() {
		t.Error("AndroidKeyAttestation is not pkg/attestation/appraisal/appraisaltest.AndroidKeyAttestation")
	}
	if reflect.ValueOf(LockedVerifiedBoot).Pointer() != reflect.ValueOf(appraisaltest.LockedVerifiedBoot).Pointer() {
		t.Error("LockedVerifiedBoot is not pkg/attestation/appraisal/appraisaltest.LockedVerifiedBoot")
	}
	if reflect.ValueOf(NewAuthority).Pointer() != reflect.ValueOf(appraisaltest.NewAuthority).Pointer() {
		t.Error("NewAuthority is not pkg/attestation/appraisal/appraisaltest.NewAuthority")
	}
}
