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

package server

import (
	"fmt"
	"testing"
)

// (2c) A zero-extended WAL tail replays. go-qrdb v0.58.7-alpha fixed this
// half of the damaged-tail defect, so it runs in the default tag set; the
// truncated half stays in TestWALReboot_DamagedTailReplays (wal_repro).
func TestWALReboot_ExtendedTailReplays(t *testing.T) {
	for _, delta := range walRebootExtendedTailDeltas {
		t.Run(fmt.Sprintf("delta=%d", delta), func(t *testing.T) {
			walRebootDamagedTailScenario(t, delta)
		})
	}
}
