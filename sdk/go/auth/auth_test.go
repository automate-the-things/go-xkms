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

package auth

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if reflect.TypeFor[Identity]() != reflect.TypeFor[auth.Identity]() {
		t.Error("Identity is not pkg/auth.Identity")
	}
	funcs := map[string][2]any{
		"NewAuthorizer": {NewAuthorizer, auth.NewAuthorizer},
		"WithIdentity":  {WithIdentity, auth.WithIdentity},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/auth.%s", name, name)
		}
	}
}
