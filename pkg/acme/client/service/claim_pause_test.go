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
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
)

// TestClaimPause_StaysInBounds covers every value a small base allows: the
// wait is in [base, 3*base), and both ends of that range occur.
func TestClaimPause_StaysInBounds(t *testing.T) {
	const base = 2 * time.Nanosecond
	seen := make(map[time.Duration]int)
	for range 2000 {
		seen[claimPause(rand.Reader, base)]++
	}
	for pause := range seen {
		assert.GreaterOrEqual(t, pause, base)
		assert.Less(t, pause, 3*base)
	}
	assert.Len(t, seen, int(2*base), "every wait in the range occurs")
}

// TestClaimPause_DeploymentClaim checks the bounds for the pause in use.
func TestClaimPause_DeploymentClaim(t *testing.T) {
	assert.Equal(t, deploymentClaimPause, claimPause(bytes.NewReader(make([]byte, 64)), deploymentClaimPause),
		"the smallest random part is zero")
	for range 1000 {
		pause := claimPause(rand.Reader, deploymentClaimPause)
		assert.GreaterOrEqual(t, pause, deploymentClaimPause)
		assert.Less(t, pause, 3*deploymentClaimPause)
	}
}

// TestClaimPause_RandomSourceFails checks that a failing random source leaves
// the base pause and not none.
func TestClaimPause_RandomSourceFails(t *testing.T) {
	failing := iotest.ErrReader(errors.New("no randomness"))
	assert.Equal(t, deploymentClaimPause, claimPause(failing, deploymentClaimPause))
}
