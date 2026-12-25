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

package rest

import (
	"strings"
	"testing"
)

// TestRoutes_NoRemoteReattestVerb proves the remote re-attest verb is not on
// the public REST surface: re-attesting a device is in-process only
// (continuous.Engine.Reattest) until its wire scope is settled.
func TestRoutes_NoRemoteReattestVerb(t *testing.T) {
	for _, r := range Routes() {
		if r.Method == "POST" && strings.HasSuffix(r.Pattern, "/attestation/verdicts") {
			t.Fatalf("remote re-attest route %s %s is registered", r.Method, r.Pattern)
		}
	}
}
