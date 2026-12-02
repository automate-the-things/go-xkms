// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package keyops_parity_test

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMain gives every service this package's tests build through
// xkms.NewService an in-memory key-use audit sink: a service with no sink
// fails every key use.
func TestMain(m *testing.M) {
	xkms.SetDefaultKeyUseAuditLogger(audittest.Discard{})
	os.Exit(m.Run())
}
