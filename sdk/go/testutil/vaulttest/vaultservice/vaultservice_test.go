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

package vaultservice

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/vaulttest/vaultservice"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if Tenant != vaultservice.Tenant {
		t.Error("Tenant is not pkg/testutil/vaulttest/vaultservice.Tenant")
	}
	if reflect.ValueOf(New).Pointer() != reflect.ValueOf(vaultservice.New).Pointer() {
		t.Error("New is not pkg/testutil/vaulttest/vaultservice.New")
	}
}
