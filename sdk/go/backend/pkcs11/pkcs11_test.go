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

//go:build pkcs11

package pkcs11

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if ErrLibraryNotFound != pkcs11.ErrLibraryNotFound {
		t.Error("ErrLibraryNotFound is not pkg/backend/pkcs11.ErrLibraryNotFound")
	}
	if ErrSessionPoolLogin != pkcs11.ErrSessionPoolLogin {
		t.Error("ErrSessionPoolLogin is not pkg/backend/pkcs11.ErrSessionPoolLogin")
	}
}
