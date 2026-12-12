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

package xkmsdtest

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if RelyingParty != xkmsdtest.RelyingParty {
		t.Error("RelyingParty is not test/integration/xkmsdtest.RelyingParty")
	}
	if reflect.TypeFor[Server]() != reflect.TypeFor[xkmsdtest.Server]() {
		t.Error("Server is not test/integration/xkmsdtest.Server")
	}
	if reflect.ValueOf(Start).Pointer() != reflect.ValueOf(xkmsdtest.Start).Pointer() {
		t.Error("Start is not test/integration/xkmsdtest.Start")
	}
}
