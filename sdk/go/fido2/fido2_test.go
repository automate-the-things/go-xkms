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

package fido2

import (
	"testing"

	pkgfido2 "github.com/jeremyhahn/go-xkms/pkg/fido2"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if ErrNoDeviceFound != pkgfido2.ErrNoDeviceFound {
		t.Error("ErrNoDeviceFound is not pkg/fido2.ErrNoDeviceFound")
	}
}
