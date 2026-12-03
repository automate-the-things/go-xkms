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

//go:build wal_repro

package server

import (
	"fmt"
	"testing"
)

// Red reproductions of go-qrdb encfs WAL defects, built only with the
// wal_repro tag and run by `make test-wal-repro`, which is expected red
// until the pinned go-qrdb carries the fixes. The scenarios live in
// wal_reboot_defect_test.go, whose TestWALRebootDefect_ guards run them in
// the default tag set and require the defects to still reproduce.

// (1b) Acknowledged but unsynced writes survive an unclean stop.
func TestWALReboot_UnsyncedAcknowledgedWritesSurviveUncleanStop(t *testing.T) {
	walRebootUnsyncedScenario(t)
}

// (2c) A torn or zero-extended WAL tail replays.
func TestWALReboot_DamagedTailReplays(t *testing.T) {
	for _, delta := range walRebootDamageDeltas {
		t.Run(fmt.Sprintf("delta=%d", delta), func(t *testing.T) {
			walRebootDamagedTailScenario(t, delta)
		})
	}
}

// (2d) The synced prefix survives a torn overwrite of its partial block.
func TestWALReboot_SyncedPrefixSurvivesTornPartialBlockOverwrite(t *testing.T) {
	walRebootTornPartialBlockScenario(t)
}
