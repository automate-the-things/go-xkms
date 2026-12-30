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

package appraisal_test

import (
	"context"
	"encoding/base64"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// signedLayerToken is a compact JWS whose payload carries jti and layer;
// GetLayer reads it without verifying, so the signature is a placeholder.
func signedLayerToken(jti, layer string) string {
	payload := `{"jti":"` + jti + `","layer":"` + layer + `"}`
	return "eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
}

// A record kept before the layer results carried the appraisal-identifier
// jti holds layers under their own random jti: GetLayer still finds each by
// its layer claim, and an unknown layer stays missing.
func TestResults_GetLayerOfPreUpgradeRecord(t *testing.T) {
	ctx := context.Background()
	const tenant = "acme"
	const id = "0102030405060708090a0b0c0d0e0f10"
	kept, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	hardware := signedLayerToken("a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", "hardware")
	boot := signedLayerToken("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "boot")
	if err := kept.Keep(ctx, tenant, &appraisal.AttestationResult{ID: id, Verified: true, Results: []string{hardware, boot}}); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	for layer, want := range map[string]string{"hardware": hardware, "boot": boot} {
		got, found, err := kept.GetLayer(ctx, tenant, id, layer)
		if err != nil || !found {
			t.Fatalf("GetLayer %s of a pre-upgrade record: found %v, %v; want the kept layer", layer, found, err)
		}
		if len(got.Results) != 1 || got.Results[0] != want {
			t.Fatalf("GetLayer %s: %d results; want the one %s token", layer, len(got.Results), layer)
		}
	}
	if _, found, err := kept.GetLayer(ctx, tenant, id, "vm"); err != nil || found {
		t.Fatalf("vm layer of a pre-upgrade record: found %v, %v; want none", found, err)
	}
}
