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

package vtpmappraisal

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
)

// hostPlacements are the placements a host's appraisal can carry, each with
// the status its node result has.
var hostPlacements = map[string]struct {
	placement appraisal.Placement
	status    results.Tier
}{
	"verified": {
		appraisal.Placement{Outcome: appraisal.AppraisalPass, InfrastructureProvider: "gcp", Zone: "europe-west4-a"},
		results.TierNone,
	},
	"forged": {appraisal.Placement{Outcome: appraisal.AppraisalForged, Detail: "refused"}, results.TierContraindicated},
	"absent": {appraisal.Placement{Outcome: appraisal.AppraisalAbsent, Detail: "no keys"}, results.TierWarning},
}

// wantHostTier fails the test unless the stored host result has tier want.
func (w *world) wantHostTier(want results.Tier) {
	w.t.Helper()
	got, err := w.app.hostTier(testTenant, &w.record)
	if err != nil {
		w.t.Fatalf("hostTier: %v", err)
	}
	if got != want {
		w.t.Fatalf("host tier = %q, want %q", got, want)
	}
}

// admitted fails the test unless the vm appraisal gives a result that names
// an affirming host.
func (w *world) admitted() {
	w.t.Helper()
	r, err := w.appraise()
	if err != nil {
		w.t.Fatalf("appraise: %v", err)
	}
	if r.HostResult != results.TierAffirming || r.Status != results.TierAffirming {
		w.t.Fatalf("host result %q, status %q; want both affirming", r.HostResult, r.Status)
	}
}

// The node result the issuer builds from a host's placement leaves the
// host's tier as it is without one: an affirming host still roots a vm
// layer, and a warning one is still refused.
func TestAppraise_BuiltPlacementKeepsTheHostTier(t *testing.T) {
	for name, tc := range hostPlacements {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.wantHostTier(results.TierAffirming)
			w.record.Placement = &tc.placement
			w.wantHostTier(results.TierAffirming)
			w.admitted()

			// Without a root class the hardware layer warns.
			w = newWorld(t)
			w.record.RootClass = ""
			w.wantHostTier(results.TierWarning)
			w.record.Placement = &tc.placement
			w.wantHostTier(results.TierWarning)
			w.refused(ErrHostNotAffirming)
		})
	}
}

// The node result a host's appraisal kept leaves the host's tier as it is
// without one, and hides no other kept layer's status.
func TestAppraise_KeptPlacementKeepsTheHostTier(t *testing.T) {
	for name, tc := range hostPlacements {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			hardware := storedLayer(t, w.record.ID+".hardware", "hardware", "affirming")
			node := storedLayer(t, w.record.ID+".node", "node", string(tc.status))
			w.record.Results = []string{hardware, storedLayer(t, w.record.ID+".boot", "boot", "affirming"), node}
			w.wantHostTier(results.TierAffirming)
			w.admitted()

			w = newWorld(t)
			w.record.Results = []string{hardware, storedLayer(t, w.record.ID+".boot", "boot", "contraindicated"), node}
			w.wantHostTier(results.TierContraindicated)
			w.refused(ErrHostNotAffirming)
		})
	}
}

// A kept token that does not decode, or that names no layer and no affirming
// status, is no node result: the host is refused, with a placement as
// without one.
func TestAppraise_UnreadableKeptLayerRefused(t *testing.T) {
	for name, token := range map[string]string{
		"not a compact JWS":      "node",
		"payload not base64url":  "eyJhbGciOiJFUzI1NiJ9.!.c2ln",
		"payload not JSON":       "eyJhbGciOiJFUzI1NiJ9.bm9kZQ.c2ln",
		"no layer, no claim":     storedLayer(t, "host-appraisal-1.node", "", "none"),
		"another layer, no tier": storedLayer(t, "host-appraisal-1.boot", "boot", ""),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.record.Results = []string{
				storedLayer(t, w.record.ID+".hardware", "hardware", "affirming"),
				storedLayer(t, w.record.ID+".node", "node", "none"),
				token,
			}
			w.refused(ErrHostNotAffirming)
		})
	}
}
