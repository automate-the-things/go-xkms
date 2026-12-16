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

package barriertest

import (
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
)

func TestAliasesAreTheSourceSymbols(t *testing.T) {
	if reflect.ValueOf(NewRegistry).Pointer() != reflect.ValueOf(barriertest.NewRegistry).Pointer() {
		t.Error("NewRegistry is not pkg/testutil/barriertest.NewRegistry")
	}
}
