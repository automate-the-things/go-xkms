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
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// verifiedPlacement is the placement of a verified document that states the
// provider and the zone, and neither a region nor an instance family.
func verifiedPlacement() *appraisal.Placement {
	return &appraisal.Placement{
		Outcome: appraisal.AppraisalPass, InfrastructureProvider: "gcp", Zone: "europe-west4-a",
	}
}

// refusedPlacement is a placement with the outcome of a document that did
// not verify. It carries claims all the same, which the appraisal never
// does, so a test sees that no signed result repeats them.
func refusedPlacement(outcome appraisal.AppraisalOutcome) *appraisal.Placement {
	p := verifiedPlacement()
	p.Outcome, p.Detail = outcome, "the document was not accepted"
	return p
}

// placedAppraisal is tpmAppraisal with the placement p.
func placedAppraisal(p *appraisal.Placement) *appraisal.AttestationResult {
	ar := tpmAppraisal()
	ar.Placement = p
	return ar
}

// TestResults_PlacementResultNeverAffirms: the node result makes no claim
// for a verified document, contraindicates for a forged one and warns for
// one that could not be judged; a skipped one makes no claim either. No
// outcome affirms, and only a verified document's claims are carried.
func TestResults_PlacementResultNeverAffirms(t *testing.T) {
	iss, _ := newIssuer(t)
	for name, tc := range map[string]struct {
		placement *appraisal.Placement
		vector    TrustVector
		status    Tier
		stated    appraisal.Placement
		endorser  string
	}{
		"verified": {verifiedPlacement(), TrustVector{}, TierNone, *verifiedPlacement(), "gcp"},
		"forged": {
			refusedPlacement(appraisal.AppraisalForged), TrustVector{SourcedData: ValueContraindicated}, TierContraindicated,
			appraisal.Placement{Outcome: appraisal.AppraisalForged, Detail: "the document was not accepted"}, "",
		},
		"absent": {
			refusedPlacement(appraisal.AppraisalAbsent), TrustVector{SourcedData: ValueWarning}, TierWarning,
			appraisal.Placement{Outcome: appraisal.AppraisalAbsent, Detail: "the document was not accepted"}, "",
		},
		"skipped": {
			refusedPlacement(appraisal.AppraisalSkipped), TrustVector{}, TierNone,
			appraisal.Placement{Outcome: appraisal.AppraisalSkipped, Detail: "the document was not accepted"}, "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			rs, err := iss.Results("acme", placedAppraisal(tc.placement))
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != 3 {
				t.Fatalf("issued %d results, want hardware, boot and node", len(rs))
			}
			node := rs[2]
			if node.Layer != LayerNode || node.Class != ClassProviderDocument {
				t.Fatalf("last result is layer %q class %q, want the node layer's provider document", node.Layer, node.Class)
			}
			if node.Status != tc.status || node.TrustVector != tc.vector {
				t.Errorf("status = %s, vector %+v; want %s, %+v", node.Status, node.TrustVector, tc.status, tc.vector)
			}
			if node.Placement == nil || *node.Placement != tc.stated || node.Endorser != tc.endorser {
				t.Errorf("placement = %+v endorsed by %q, want %+v by %q", node.Placement, node.Endorser, tc.stated, tc.endorser)
			}
			if node.RootClass != "" || len(node.Basis.Checks) != 0 {
				t.Errorf("node result has root class %q and checks %+v, want neither", node.RootClass, node.Basis.Checks)
			}
		})
	}
}

// TestResults_UnknownPlacementOutcomeRefused: a placement whose outcome is
// not one of the appraisal package's words, or is empty, issues no result of
// any layer, signed or not.
func TestResults_UnknownPlacementOutcomeRefused(t *testing.T) {
	iss, _ := newIssuer(t)
	for _, outcome := range []appraisal.AppraisalOutcome{"maybe", "PASS", ""} {
		ar := placedAppraisal(refusedPlacement(outcome))
		if rs, err := iss.Results("acme", ar); !errors.Is(err, ErrInvalidResult) || rs != nil {
			t.Errorf("Results with outcome %q = %+v, %v; want ErrInvalidResult", outcome, rs, err)
		}
		if tokens, err := iss.IssueResults("acme", ar); !errors.Is(err, ErrInvalidResult) || tokens != nil {
			t.Errorf("IssueResults with outcome %q = %q, %v; want ErrInvalidResult", outcome, tokens, err)
		}
	}
}

// TestResults_PlacementLeavesLayerResultsUnchanged: the hardware, firmware,
// boot and os results are the same whatever the provider document says, and
// a document alone gives an appraisal that covers no layer no result.
func TestResults_PlacementLeavesLayerResultsUnchanged(t *testing.T) {
	iss, _ := newIssuer(t)
	every := func(p *appraisal.Placement) *appraisal.AttestationResult {
		ar := stagedAppraisal()
		ar.IMAMeasurements = &appraisal.IMAMeasurements{Class: "measured"}
		ar.Checks = append(ar.Checks, check(appraisal.AppraisalCheckIMALog, appraisal.AppraisalPass))
		ar.Placement = p
		return ar
	}
	// The identifier is drawn per call and the time is the issuer's: both
	// may differ between two issues of one appraisal.
	layers := func(p *appraisal.Placement) []Result {
		t.Helper()
		rs, err := iss.Results("acme", every(p))
		if err != nil {
			t.Fatal(err)
		}
		for n := range rs {
			rs[n].ID, rs[n].IssuedAt, rs[n].ExpiresAt = "", 0, 0
		}
		return rs
	}
	without := layers(nil)
	var names []Layer
	for _, r := range without {
		names = append(names, r.Layer)
	}
	if want := []Layer{LayerHardware, LayerFirmware, LayerBoot, LayerOS}; !reflect.DeepEqual(names, want) {
		t.Fatalf("layers without placement = %q, want %q", names, want)
	}
	for name, p := range map[string]*appraisal.Placement{
		"verified": verifiedPlacement(),
		"forged":   refusedPlacement(appraisal.AppraisalForged),
		"absent":   refusedPlacement(appraisal.AppraisalAbsent),
	} {
		with := layers(p)
		if len(with) != len(without)+1 || with[len(without)].Layer != LayerNode {
			t.Fatalf("%s: issued %d results, want the %d others and then the node's", name, len(with), len(without))
		}
		for n := range without {
			got, err := json.Marshal(with[n])
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(without[n])
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Errorf("%s: %s result changed:\n got  %s\n want %s", name, without[n].Layer, got, want)
			}
		}
	}

	alone := &appraisal.AttestationResult{Placement: verifiedPlacement()}
	if rs, err := iss.Results("acme", alone); !errors.Is(err, ErrNoLayer) {
		t.Errorf("a placement without a layer gives %+v, %v; want ErrNoLayer", rs, err)
	}
}

// TestIssueAndVerify_PlacementResult: the node result is signed and verifies
// as every layer's does, names its appraisal and layer in its jti, and its
// payload has no member for a claim the document does not state.
func TestIssueAndVerify_PlacementResult(t *testing.T) {
	iss, key := newIssuer(t)
	ar := placedAppraisal(verifiedPlacement())
	ar.ID = "appraisal-1"
	tokens, err := iss.IssueResults("acme", ar)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 3 {
		t.Fatalf("tokens = %d, want hardware, boot and node", len(tokens))
	}
	r, err := Verify(tokens[2], key.Public(), es256, fixedAt.Add(time.Minute))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if r.ID != appraisal.LayerResultID("appraisal-1", "node") || r.Layer != LayerNode ||
		r.Class != ClassProviderDocument || r.Status != TierNone || r.Tenant != "acme" {
		t.Errorf("verified node result = %+v", r)
	}
	if r.Placement == nil || *r.Placement != *verifiedPlacement() || r.Endorser != "gcp" {
		t.Errorf("verified placement = %+v endorsed by %q", r.Placement, r.Endorser)
	}
	payload := string(tokenPayload(t, tokens[2]))
	for _, member := range []string{`"region"`, `"instance_family"`} {
		if strings.Contains(payload, member) {
			t.Errorf("payload %s has the member %s the document does not state", payload, member)
		}
	}
	for _, token := range tokens[:2] {
		if p := string(tokenPayload(t, token)); strings.Contains(p, `"placement"`) || strings.Contains(p, `"endorser"`) {
			t.Errorf("payload %s carries a placement member", p)
		}
	}
}
