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

package uhid

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/uhid"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if MaxReportDescriptorSize != uhid.MaxReportDescriptorSize {
		t.Error("MaxReportDescriptorSize is not pkg/fido2/uhid.MaxReportDescriptorSize")
	}
	errs := map[string][2]error{
		"ErrDeviceAlreadyCreated": {ErrDeviceAlreadyCreated, uhid.ErrDeviceAlreadyCreated},
		"ErrInvalidPacket":        {ErrInvalidPacket, uhid.ErrInvalidPacket},
	}
	for name, e := range errs {
		if e[0] != e[1] {
			t.Errorf("%s is not pkg/fido2/uhid.%s", name, name)
		}
	}
	funcs := map[string][2]any{
		"SerializeCreate2Request": {SerializeCreate2Request, uhid.SerializeCreate2Request},
		"SerializeInput2Request":  {SerializeInput2Request, uhid.SerializeInput2Request},
	}
	for name, f := range funcs {
		if reflect.ValueOf(f[0]).Pointer() != reflect.ValueOf(f[1]).Pointer() {
			t.Errorf("%s is not pkg/fido2/uhid.%s", name, name)
		}
	}
}
