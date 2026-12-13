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

package ca

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if ErrProfileNotFound != ca.ErrProfileNotFound {
		t.Error("ErrProfileNotFound is not pkg/ca.ErrProfileNotFound")
	}
	tys := map[string][2]reflect.Type{
		"CertificateRequest":  {reflect.TypeFor[CertificateRequest](), reflect.TypeFor[ca.CertificateRequest]()},
		"MultiIdentityParams": {reflect.TypeFor[MultiIdentityParams](), reflect.TypeFor[ca.MultiIdentityParams]()},
	}
	for name, ty := range tys {
		if ty[0] != ty[1] {
			t.Errorf("%s is not pkg/ca.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"DefaultMultiIdentityCAConfig": {DefaultMultiIdentityCAConfig, ca.DefaultMultiIdentityCAConfig},
		"NewDefaultProfileRegistry":    {NewDefaultProfileRegistry, ca.NewDefaultProfileRegistry},
		"NewFromMultiIdentityConfig":   {NewFromMultiIdentityConfig, ca.NewFromMultiIdentityConfig},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/ca.%s", name, name)
		}
	}
}
