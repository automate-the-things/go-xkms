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
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// An appraisal ID of the longest length Keep accepts has no storable
// separate layer key: GetLayer still reads the signed layer from the
// whole-appraisal record instead of refusing the derived key's name.
func TestResults_GetLayerOfMaximumLengthID(t *testing.T) {
	ctx := context.Background()
	const tenant = "acme"
	id := strings.Repeat("a", 253)
	kept, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	boot := signedLayerToken(appraisal.LayerResultID(id, "boot"), "boot")
	hardware := signedLayerToken(appraisal.LayerResultID(id, "hardware"), "hardware")
	if err := kept.Keep(ctx, tenant, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, ID: id, Verified: true, Results: []string{hardware, boot}}); err != nil {
		t.Fatalf("Keep of a 253-byte ID: %v", err)
	}
	got, found, err := kept.GetLayer(ctx, tenant, id, "boot")
	if err != nil || !found {
		t.Fatalf("GetLayer boot of a 253-byte ID: found %v, %v; want the signed layer", found, err)
	}
	if len(got.Results) != 1 || got.Results[0] != boot {
		t.Fatalf("GetLayer boot: %d results; want the one boot token", len(got.Results))
	}
	if _, found, err := kept.GetLayer(ctx, tenant, id, "vm"); err != nil || found {
		t.Fatalf("GetLayer vm of a 253-byte ID: found %v, %v; want none", found, err)
	}
}
