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

package xkms

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	tys := map[string][2]reflect.Type{
		"Backend":       {reflect.TypeFor[Backend](), reflect.TypeFor[xkms.Backend]()},
		"BackendConfig": {reflect.TypeFor[BackendConfig](), reflect.TypeFor[xkms.BackendConfig]()},
		"XKMSService":   {reflect.TypeFor[XKMSService](), reflect.TypeFor[xkms.XKMSService]()},
	}
	for name, ty := range tys {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/xkms.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"New":       {New, xkms.New},
		"PivSlotCN": {PivSlotCN, xkms.PivSlotCN},
		"Reset":     {Reset, xkms.Reset},
		"ResetPIV":  {ResetPIV, xkms.ResetPIV},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/xkms.%s", name, name)
		}
	}
}
