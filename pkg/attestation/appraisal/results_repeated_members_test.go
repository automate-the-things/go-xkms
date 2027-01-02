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
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// repeatedClocks are the clock members of stored records that have the clock,
// or a counter of it, more than once. The last value of each reads as a clock
// of reset count 8.
func repeatedClocks() map[string]string {
	return map[string]string{
		"clock, null first":         `"quote_clock":null,"quote_clock":{"reset_count":8}`,
		"clock, two values":         `"quote_clock":{"reset_count":2},"quote_clock":{"reset_count":8}`,
		"clock, one value twice":    `"quote_clock":{"reset_count":8},"quote_clock":{"reset_count":8}`,
		"clock, one name escaped":   `"quote\u005fclock":null,"quote_clock":{"reset_count":8}`,
		"reset count, null first":   `"quote_clock":{"reset_count":null,"reset_count":8}`,
		"reset count, two values":   `"quote_clock":{"reset_count":2,"reset_count":8}`,
		"restart count, null first": `"quote_clock":{"reset_count":8,"restart_count":null,"restart_count":3}`,
		"clock count, null first":   `"quote_clock":{"reset_count":8,"clock":null,"clock":200}`,
	}
}

// A record that repeats its clock or a counter of it orders nothing, so the
// appraisal of a quote with a lower reset count replaces it.
func TestResults_RecordReplacesARepeatedClock(t *testing.T) {
	ctx := context.Background()
	for name, clock := range repeatedClocks() {
		for _, version := range []int{appraisal.ResultFormatVersion, appraisal.ResultFormatVersion + 1} {
			t.Run(fmt.Sprintf("%s, version %d", name, version), func(t *testing.T) {
				store := appraisaltest.NewMemoryStore()
				results := newResults(t, store)
				if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), appraisal.QuoteClock{ResetCount: 8}); err != nil {
					t.Fatal(err)
				}
				overwriteOnly(t, store, fmt.Sprintf(`{"subject":"s","result":{"format_version":%d,"id":"old"},%s}`, version, clock))
				if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), appraisal.QuoteClock{ResetCount: 7}); err != nil {
					t.Fatal(err)
				}
				if got, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found || got.Result.ID != "new" {
					t.Fatalf("Latest = %+v, %v, %v; want the new record", got, found, err)
				}
			})
		}
	}
}

// A record of the current version that repeats its clock or a counter of it is
// refused by Latest and left out by List.
func TestResults_RefusesARepeatedClock(t *testing.T) {
	ctx := context.Background()
	for name, clock := range repeatedClocks() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{ResetCount: 8}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, fmt.Sprintf(`{"subject":"s","result":{"format_version":%d,"id":"r1"},%s}`, appraisal.ResultFormatVersion, clock))
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err == nil || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want an error and no record", got, found, err)
			}
			if list, err := results.List(ctx, formatTenant); err != nil || len(list) != 0 {
				t.Fatalf("List = %+v, %v; want no record", list, err)
			}
		})
	}
}

// A payload that repeats jti names no layer, whatever each of them holds, so
// the layer is read from the record of the whole appraisal or not found.
func TestResults_GetLayerRefusesARepeatedID(t *testing.T) {
	ctx := context.Background()
	const id = "0102030405060708090a0b0c0d0e0f10"
	layerID := appraisal.LayerResultID(id, "vm")
	otherID := appraisal.LayerResultID("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "vm")
	vm := signedLayerToken(layerID, "vm")
	for name, payload := range map[string]string{
		"a number, then the layer": `{"jti":7,"jti":"` + layerID + `","layer":"vm"}`,
		"null, then the layer":     `{"jti":null,"jti":"` + layerID + `","layer":"vm"}`,
		"another, then the layer":  `{"jti":"` + otherID + `","jti":"` + layerID + `","layer":"vm"}`,
		"the layer twice":          `{"jti":"` + layerID + `","layer":"vm","jti":"` + layerID + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			results := newResults(t, appraisaltest.NewMemoryStore())
			kept := currentResult(layerID)
			kept.Results = []string{signedPayloadToken(payload)}
			if err := results.Keep(ctx, formatTenant, kept); err != nil {
				t.Fatalf("Keep the layer: %v", err)
			}
			if got, found, err := results.GetLayer(ctx, formatTenant, id, "vm"); err != nil || found || got != nil {
				t.Errorf("GetLayer = %+v, %v, %v; want none", got, found, err)
			}
			whole := currentResult(id)
			whole.Results = []string{signedPayloadToken(payload), vm}
			if err := results.Keep(ctx, formatTenant, whole); err != nil {
				t.Fatalf("Keep the appraisal: %v", err)
			}
			got, found, err := results.GetLayer(ctx, formatTenant, id, "vm")
			if err != nil || !found || got.ID != id || len(got.Results) != 1 || got.Results[0] != vm {
				t.Errorf("GetLayer = %+v, %v, %v; want the one sound vm token of the whole record", got, found, err)
			}
		})
	}
}
