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
	"encoding/json"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// TestBasis_OSClaimsUseTheirRegisteredNames: the os result's claims are
// serialized under the names the claim registry gives them,
// ima_measurements and ima_policy_exceptions.
func TestBasis_OSClaimsUseTheirRegisteredNames(t *testing.T) {
	raw, err := json.Marshal(Basis{
		IMAMeasurements:     &appraisal.IMAMeasurements{},
		IMAPolicyExceptions: []string{"/var/lib/data/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ima_measurements", "ima_policy_exceptions"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("basis %s lacks the claim %s", raw, name)
		}
	}
}

// TestResult_PlacementClaimsUseTheirRegisteredNames: the node result's
// members are placement and endorser, and beside the outcome placement holds
// only claims the registry has in the node layer, as endorsed.
func TestResult_PlacementClaimsUseTheirRegisteredNames(t *testing.T) {
	raw, err := json.Marshal(placementResult(&appraisal.Placement{
		Outcome: appraisal.AppraisalPass, InfrastructureProvider: "gcp",
		Region: "europe-west4", Zone: "europe-west4-a", InstanceFamily: "n2d",
	}))
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Placement map[string]string `json:"placement"`
		Endorser  string            `json:"endorser"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if fields.Endorser != "gcp" || fields.Placement["outcome"] != string(appraisal.AppraisalPass) {
		t.Fatalf("node result = %s, want the outcome pass endorsed by gcp", raw)
	}
	delete(fields.Placement, "outcome")
	if len(fields.Placement) != 4 {
		t.Errorf("placement of %s states %d claims, want four", raw, len(fields.Placement))
	}
	for name := range fields.Placement {
		if c, ok := claims.Lookup(name); !ok || c.Layer != claims.LayerNode {
			t.Errorf("placement member %s is no registered claim of the node layer", name)
		}
		if err := claims.Check(name, claims.ClassEndorsed); err != nil {
			t.Errorf("Check(%s, endorsed) = %v, want nil", name, err)
		}
	}
}
