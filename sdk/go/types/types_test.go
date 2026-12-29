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

package types

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if KeyTypeEncryption != types.KeyTypeEncryption {
		t.Error("KeyTypeEncryption is not pkg/types.KeyTypeEncryption")
	}
	if TPMPolicyPlatform != types.TPMPolicyPlatform {
		t.Error("TPMPolicyPlatform is not pkg/types.TPMPolicyPlatform")
	}
	tys := map[string][2]reflect.Type{
		"BackendType":   {reflect.TypeFor[BackendType](), reflect.TypeFor[types.BackendType]()},
		"Capabilities":  {reflect.TypeFor[Capabilities](), reflect.TypeFor[types.Capabilities]()},
		"ECCAttributes": {reflect.TypeFor[ECCAttributes](), reflect.TypeFor[types.ECCAttributes]()},
		"FSExtension":   {reflect.TypeFor[FSExtension](), reflect.TypeFor[types.FSExtension]()},
		"KeyAttributes": {reflect.TypeFor[KeyAttributes](), reflect.TypeFor[types.KeyAttributes]()},
		"KeyProvider":   {reflect.TypeFor[KeyProvider](), reflect.TypeFor[types.KeyProvider]()},
		"StoreType":     {reflect.TypeFor[StoreType](), reflect.TypeFor[types.StoreType]()},
		"TPMAttributes": {reflect.TypeFor[TPMAttributes](), reflect.TypeFor[types.TPMAttributes]()},
	}
	for name, ty := range tys {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/types.%s", name, name)
		}
	}
}
