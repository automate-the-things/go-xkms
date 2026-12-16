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

package vaulttest

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/vaulttest"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if RelyingParty != vaulttest.RelyingParty {
		t.Error("RelyingParty is not pkg/testutil/vaulttest.RelyingParty")
	}
	if reflect.TypeFor[SimulatedKey]() != reflect.TypeFor[vaulttest.SimulatedKey]() {
		t.Error("SimulatedKey is not pkg/testutil/vaulttest.SimulatedKey")
	}
	if reflect.ValueOf(NewSimulatedKey).Pointer() != reflect.ValueOf(vaulttest.NewSimulatedKey).Pointer() {
		t.Error("NewSimulatedKey is not pkg/testutil/vaulttest.NewSimulatedKey")
	}
}
