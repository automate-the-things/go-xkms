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

package results

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// TestResults_OSLayerOnlyWithAList: an appraisal that was given no IMA list
// issues no os result, so the os layer is never reported from evidence nobody
// supplied, while a list that was judged issues one, whether it held entries
// or none.
func TestResults_OSLayerOnlyWithAList(t *testing.T) {
	iss, _ := newIssuer(t)
	for name, tc := range map[string]struct {
		m      *appraisal.IMAMeasurements
		wantOS bool
	}{
		"no list":    {nil, false},
		"empty list": {&appraisal.IMAMeasurements{Class: "declared", Unanchored: true}, true},
		"list":       {&appraisal.IMAMeasurements{Class: "measured", Entries: 4, Proven: 4, Matched: 3, BootAggregate: "matched"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			ar := tpmAppraisal()
			ar.IMAMeasurements = tc.m
			if tc.m != nil {
				ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalPass))
			}
			rs, err := iss.Results("acme", ar)
			if err != nil {
				t.Fatal(err)
			}
			var got []*appraisal.IMAMeasurements
			for _, r := range rs {
				if r.Layer == LayerOS {
					got = append(got, r.Basis.IMAMeasurements)
				}
			}
			switch {
			case !tc.wantOS && len(got) != 0:
				t.Fatalf("an appraisal without a list issued an os result: %+v", rs)
			case tc.wantOS && (len(got) != 1 || got[0] != tc.m):
				t.Fatalf("os results carry %+v, want one with the list's claim %+v", got, tc.m)
			}
		})
	}
}
