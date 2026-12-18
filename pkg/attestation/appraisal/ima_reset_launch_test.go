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

package appraisal

import (
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
)

// TestEventLogExcluded_ResetRegister10StaysInTheReplay: a quote that shows
// register 10 at its reset value proves nothing extended it, so the
// firmware event log's replay keeps judging it even when the host names it
// a launch register: a firmware log that records an extension of it is
// then a contradiction no launch-register exclusion hides.
func TestEventLogExcluded_ResetRegister10StaysInTheReplay(t *testing.T) {
	launch := []uint32{evidence.IMAPCR, 16}
	for name, j := range map[string]judgedRegisters{
		"no list":         {imaAtReset: true},
		"unanchored list": {imaList: true, imaAtReset: true},
	} {
		t.Run(name, func(t *testing.T) {
			got := j.eventLogExcluded(launch)
			if slices.Contains(got, evidence.IMAPCR) || !slices.Contains(got, 16) {
				t.Fatalf("eventLogExcluded(%v) = %v, want 16 only", launch, got)
			}
			if !slices.Equal(launch, []uint32{evidence.IMAPCR, 16}) {
				t.Fatalf("launch registers changed to %v", launch)
			}
		})
	}
	// An extended register 10 beside a list stays out of the replay.
	if got := (judgedRegisters{imaList: true}).eventLogExcluded([]uint32{16}); !slices.Contains(got, evidence.IMAPCR) {
		t.Fatalf("eventLogExcluded = %v, want register 10 excluded", got)
	}
}
