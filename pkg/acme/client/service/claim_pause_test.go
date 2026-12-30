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

package service

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestClaimPause_EveryOffset covers every wait a small base allows, with an
// attempt for each: the wait is in [base, 3*base), and both ends occur.
func TestClaimPause_EveryOffset(t *testing.T) {
	const base = 2 * time.Nanosecond
	for attempt, want := range map[int]time.Duration{1: 2, 6: 3, 8: 4, 2: 5} {
		assert.Equal(t, want, claimPause("HOLDER", attempt, base), "attempt %d", attempt)
	}
}

// TestClaimPause_DeploymentClaim checks the pause in use: it stays in its
// bounds, and neither two attempts nor two holders wait equally long.
func TestClaimPause_DeploymentClaim(t *testing.T) {
	seen := make(map[time.Duration]string)
	for _, holder := range []string{"HOLDER-A", "HOLDER-B"} {
		for attempt := 1; attempt < deploymentClaimAttempts; attempt++ {
			pause := claimPause(holder, attempt, deploymentClaimPause)
			assert.Empty(t, seen[pause], "%s waits as long at attempt %d", holder, attempt)
			seen[pause] = holder
			assert.Equal(t, pause, claimPause(holder, attempt, deploymentClaimPause), "the wait needs no other input")
		}
	}
	for range 1000 {
		pause := claimPause(rand.Text(), 1, deploymentClaimPause)
		assert.GreaterOrEqual(t, pause, deploymentClaimPause)
		assert.Less(t, pause, 3*deploymentClaimPause)
	}
}
