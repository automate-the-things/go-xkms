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

package xkeytest

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/test/integration/xkeytest"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if reflect.TypeFor[Authenticator]() != reflect.TypeFor[xkeytest.Authenticator]() {
		t.Error("Authenticator is not test/integration/xkeytest.Authenticator")
	}
	if reflect.ValueOf(StartAuthenticator).Pointer() != reflect.ValueOf(xkeytest.StartAuthenticator).Pointer() {
		t.Error("StartAuthenticator is not test/integration/xkeytest.StartAuthenticator")
	}
}
