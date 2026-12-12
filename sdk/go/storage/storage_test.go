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

package storage

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if EngineFile != storage.EngineFile {
		t.Error("EngineFile is not pkg/storage.EngineFile")
	}
	types := map[string][2]reflect.Type{
		"Backend":           {reflect.TypeFor[Backend](), reflect.TypeFor[storage.Backend]()},
		"CompareAndDeleter": {reflect.TypeFor[CompareAndDeleter](), reflect.TypeFor[storage.CompareAndDeleter]()},
		"CompareAndSwapper": {reflect.TypeFor[CompareAndSwapper](), reflect.TypeFor[storage.CompareAndSwapper]()},
		"EngineConfig":      {reflect.TypeFor[EngineConfig](), reflect.TypeFor[storage.EngineConfig]()},
	}
	for name, ty := range types {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/storage.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"New":        {New, storage.New},
		"NewMemory":  {NewMemory, storage.NewMemory},
		"OpenEngine": {OpenEngine, storage.OpenEngine},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/storage.%s", name, name)
		}
	}
}
