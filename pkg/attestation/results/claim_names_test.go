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
