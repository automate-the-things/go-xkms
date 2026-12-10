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

package tpm2

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if NVOwnerIndexFirst != tpm2.NVOwnerIndexFirst || NVOwnerIndexLast != tpm2.NVOwnerIndexLast {
		t.Error("NVOwnerIndexFirst/NVOwnerIndexLast are not the pkg/tpm2 constants")
	}
	if ErrNotInitialized != tpm2.ErrNotInitialized {
		t.Error("ErrNotInitialized is not pkg/tpm2.ErrNotInitialized")
	}
	if ErrSimulatorNotAvailable != tpm2.ErrSimulatorNotAvailable {
		t.Error("ErrSimulatorNotAvailable is not pkg/tpm2.ErrSimulatorNotAvailable")
	}
	if !reflect.DeepEqual(DefaultConfig, tpm2.DefaultConfig) {
		t.Error("DefaultConfig is not pkg/tpm2.DefaultConfig")
	}
	tys := map[string][2]reflect.Type{
		"Params":                {reflect.TypeFor[Params](), reflect.TypeFor[tpm2.Params]()},
		"PropertiesFixed":       {reflect.TypeFor[PropertiesFixed](), reflect.TypeFor[tpm2.PropertiesFixed]()},
		"Quote":                 {reflect.TypeFor[Quote](), reflect.TypeFor[tpm2.Quote]()},
		"TCG_CSR_IDEVID":        {reflect.TypeFor[TCG_CSR_IDEVID](), reflect.TypeFor[tpm2.TCG_CSR_IDEVID]()},
		"TrustedPlatformModule": {reflect.TypeFor[TrustedPlatformModule](), reflect.TypeFor[tpm2.TrustedPlatformModule]()},
	}
	for name, ty := range tys {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/tpm2.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"NewTPM2":            {NewTPM2, tpm2.NewTPM2},
		"OpenSimulator":      {OpenSimulator, tpm2.OpenSimulator},
		"ProvisionFresh":     {ProvisionFresh, tpm2.ProvisionFresh},
		"UnmarshalIDevIDCSR": {UnmarshalIDevIDCSR, tpm2.UnmarshalIDevIDCSR},
		"UnpackIDevIDCSR":    {UnpackIDevIDCSR, tpm2.UnpackIDevIDCSR},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/tpm2.%s", name, name)
		}
	}
}
