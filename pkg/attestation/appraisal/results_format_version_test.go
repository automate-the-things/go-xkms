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
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

const formatTenant = "acme"

// otherFormats are the replacements of the format version member that make a
// stored record one of another version.
func otherFormats() map[string]string {
	return map[string]string{
		"no version":   ``,
		"version 0":    `"format_version":0,`,
		"next version": fmt.Sprintf(`"format_version":%d,`, appraisal.ResultFormatVersion+1),
		// A later version may change the type of any other member.
		"next version of another shape": fmt.Sprintf(`"format_version":%d,"verified":{"by":"x"},`, appraisal.ResultFormatVersion+1),
	}
}

// currentResult is a result of the current format version.
func currentResult(id string) *appraisal.AttestationResult {
	return &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, ID: id}
}

// rewriteFormat replaces the format version member of the only record in
// store with member.
func rewriteFormat(t *testing.T, store *appraisaltest.MemoryStore, member string) {
	t.Helper()
	ctx := context.Background()
	records, err := store.Scan(ctx, "")
	if err != nil || len(records) != 1 {
		t.Fatalf("Scan = %d records, %v; want 1", len(records), err)
	}
	current := fmt.Appendf(nil, `"format_version":%d,`, appraisal.ResultFormatVersion)
	for key, data := range records {
		if bytes.Count(data, current) != 1 {
			t.Fatalf("the stored record does not hold %s once: %s", current, data)
		}
		if err := store.Put(ctx, key, bytes.Replace(data, current, []byte(member), 1)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestResults_GetRefusesAnotherFormatVersion(t *testing.T) {
	ctx := context.Background()
	const id = "r1"
	for name, member := range otherFormats() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Keep(ctx, formatTenant, currentResult(id)); err != nil {
				t.Fatal(err)
			}
			if _, found, err := results.Get(ctx, formatTenant, id); err != nil || !found {
				t.Fatalf("Get of the current version: found=%v err=%v", found, err)
			}
			rewriteFormat(t, store, member)
			got, found, err := results.Get(ctx, formatTenant, id)
			if !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Fatalf("Get = %+v, %v, %v; want ErrUnsupportedResultFormat and no result", got, found, err)
			}
			got, found, err = results.GetLayer(ctx, formatTenant, id, "boot")
			if !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Fatalf("GetLayer = %+v, %v, %v; want ErrUnsupportedResultFormat and no result", got, found, err)
			}
		})
	}
}

func TestResults_LatestRefusesAnotherFormatVersion(t *testing.T) {
	ctx := context.Background()
	for name, member := range otherFormats() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{Clock: 1}); err != nil {
				t.Fatal(err)
			}
			if _, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found {
				t.Fatalf("Latest of the current version: found=%v err=%v", found, err)
			}
			rewriteFormat(t, store, member)
			got, found, err := results.Latest(ctx, formatTenant, akPEM)
			if !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want ErrUnsupportedResultFormat and no record", got, found, err)
			}
		})
	}
}

func TestResults_ListLeavesOutAnotherFormatVersion(t *testing.T) {
	ctx := context.Background()
	otherAK := []byte("-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----\n")
	for name, member := range otherFormats() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{Clock: 1}); err != nil {
				t.Fatal(err)
			}
			rewriteFormat(t, store, member)
			if err := results.Record(ctx, formatTenant, otherAK, currentResult("r2"), appraisal.QuoteClock{Clock: 1}); err != nil {
				t.Fatal(err)
			}
			list, err := results.List(ctx, formatTenant)
			if err != nil || len(list) != 1 || list[0].Result.ID != "r2" {
				t.Fatalf("List = %+v, %v; want only the record of the current version", list, err)
			}
		})
	}
}

func TestResults_KeepRefusesAnotherFormatVersion(t *testing.T) {
	ctx := context.Background()
	for _, version := range []int{0, appraisal.ResultFormatVersion + 1} {
		t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			result := currentResult("r1")
			result.FormatVersion = version
			if err := results.Keep(ctx, formatTenant, result); !errors.Is(err, appraisal.ErrUnsupportedResultFormat) {
				t.Errorf("Keep = %v, want ErrUnsupportedResultFormat", err)
			}
			if err := results.Record(ctx, formatTenant, akPEM, result, appraisal.QuoteClock{Clock: 1}); !errors.Is(err, appraisal.ErrUnsupportedResultFormat) {
				t.Errorf("Record = %v, want ErrUnsupportedResultFormat", err)
			}
			if records, err := store.Scan(ctx, ""); err != nil || len(records) != 0 {
				t.Errorf("the refused result was written: %d records, %v", len(records), err)
			}
		})
	}
}

// A stored record of another format version orders by its quote clock as one
// of the current version does: an older quote leaves it as it is, and a quote
// that is not older replaces it.
func TestResults_RecordOrdersAnotherFormatVersionByItsClock(t *testing.T) {
	ctx := context.Background()
	stored := appraisal.QuoteClock{ResetCount: 2, Clock: 200}
	for name, member := range otherFormats() {
		for _, tc := range []struct {
			name     string
			clock    appraisal.QuoteClock
			replaced bool
		}{
			{"older clock", appraisal.QuoteClock{ResetCount: 2, Clock: 100}, false},
			{"older reset", appraisal.QuoteClock{ResetCount: 1, Clock: 300}, false},
			{"same quote", stored, true},
			{"later clock", appraisal.QuoteClock{ResetCount: 2, Clock: 300}, true},
		} {
			for _, atomic := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s, %s, atomic %v", name, tc.name, atomic), func(t *testing.T) {
					memory := appraisaltest.NewMemoryStore()
					var store appraisal.ResultStore = memory
					if !atomic {
						store = plainStore{memory}
					}
					results := newResults(t, store)
					if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), stored); err != nil {
						t.Fatal(err)
					}
					rewriteFormat(t, memory, member)
					_, before := onlyRecord(t, memory)
					if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), tc.clock); err != nil {
						t.Fatal(err)
					}
					got, found, err := results.Latest(ctx, formatTenant, akPEM)
					if tc.replaced {
						if err != nil || !found || got.Result.ID != "new" || got.QuoteClock != tc.clock {
							t.Fatalf("Latest = %+v, %v, %v; want the new record", got, found, err)
						}
						return
					}
					if !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
						t.Fatalf("Latest = %+v, %v, %v; want the newer record kept and refused", got, found, err)
					}
					if _, after := onlyRecord(t, memory); !bytes.Equal(after, before) {
						t.Fatalf("an older quote changed the stored record to %s, want %s", after, before)
					}
				})
			}
		}
	}
}

// A stored record of another format version whose clock cannot be read orders
// nothing: any new result replaces it.
func TestResults_RecordReplacesAnUnreadableClock(t *testing.T) {
	ctx := context.Background()
	for name, clock := range map[string]string{
		"no clock":              ``,
		"clock of another type": `"quote_clock":"200",`,
		"count of another type": `"quote_clock":{"reset_count":"2","clock":200},`,
		// Which spelling counts would depend on their order.
		"clock in another spelling only":        `"QUOTE_CLOCK":{"clock":200},`,
		"clock in a second spelling":            `"quote_clock":{"clock":50},"QUOTE_CLOCK":{"clock":200},`,
		"count of the clock, a second spelling": `"quote_clock":{"clock":50,"CLOCK":200},`,
	} {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), appraisal.QuoteClock{Clock: 200}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, fmt.Sprintf(`{%s"result":{"format_version":%d}}`, clock, appraisal.ResultFormatVersion+1))
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), appraisal.QuoteClock{Clock: 100}); err != nil {
				t.Fatal(err)
			}
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found || got.Result.ID != "new" {
				t.Fatalf("Latest = %+v, %v, %v; want the new record", got, found, err)
			}
		})
	}
}

// A stored record of the current version whose result does not decode still
// orders by its clock: an older quote leaves its bytes as they are, and a
// quote that is not older replaces it.
func TestResults_RecordOrdersAnUndecodableResultByItsClock(t *testing.T) {
	ctx := context.Background()
	record := fmt.Sprintf(`{"subject":"s","result":{"format_version":%d,"id":7},"quote_clock":{"clock":200}}`, appraisal.ResultFormatVersion)
	for _, atomic := range []bool{true, false} {
		t.Run(fmt.Sprintf("atomic %v", atomic), func(t *testing.T) {
			memory := appraisaltest.NewMemoryStore()
			var store appraisal.ResultStore = memory
			if !atomic {
				store = plainStore{memory}
			}
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), appraisal.QuoteClock{Clock: 200}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, memory, record)
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err == nil || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want an error and no record", got, found, err)
			}
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), appraisal.QuoteClock{Clock: 100}); err != nil {
				t.Fatal(err)
			}
			if _, after := onlyRecord(t, memory); string(after) != record {
				t.Fatalf("an older quote changed the stored record to %s, want %s", after, record)
			}
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), appraisal.QuoteClock{Clock: 200}); err != nil {
				t.Fatal(err)
			}
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found || got.Result.ID != "new" {
				t.Fatalf("Latest = %+v, %v, %v; want the new record", got, found, err)
			}
		})
	}
}

// nullClocks are quote clocks with an explicit null where the clock or a
// counter of it belongs. A null read as zero would order the record.
func nullClocks() map[string]string {
	return map[string]string{
		"clock":         `{"reset_count":8,"clock":null}`,
		"restart count": `{"reset_count":8,"restart_count":null,"clock":200}`,
		"reset count":   `{"reset_count":null,"restart_count":3,"clock":200}`,
		"every counter": `{"reset_count":null,"restart_count":null,"clock":null}`,
		"quote clock":   `null`,
	}
}

// A null counter is no zero: a record that has one orders nothing, so the
// appraisal of a quote with a lower reset count replaces it.
func TestResults_RecordReplacesANullCounter(t *testing.T) {
	ctx := context.Background()
	for name, stored := range nullClocks() {
		for _, version := range []int{appraisal.ResultFormatVersion, appraisal.ResultFormatVersion + 1} {
			t.Run(fmt.Sprintf("%s, version %d", name, version), func(t *testing.T) {
				store := appraisaltest.NewMemoryStore()
				results := newResults(t, store)
				if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), appraisal.QuoteClock{ResetCount: 8}); err != nil {
					t.Fatal(err)
				}
				overwriteOnly(t, store, fmt.Sprintf(`{"subject":"s","result":{"format_version":%d,"id":"old"},"quote_clock":%s}`, version, stored))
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

// A record of the current version whose clock has a null is refused by
// Latest and left out by List: its clock is not read as zero. A counter that
// is left out is zero.
func TestResults_RefusesANullCounter(t *testing.T) {
	ctx := context.Background()
	for name, stored := range nullClocks() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{ResetCount: 8}); err != nil {
				t.Fatal(err)
			}
			record := fmt.Sprintf(`{"subject":"s","result":{"format_version":%d,"id":"r1"},"quote_clock":`, appraisal.ResultFormatVersion)
			overwriteOnly(t, store, record+`{"reset_count":8}}`)
			want := appraisal.QuoteClock{ResetCount: 8}
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found || got.QuoteClock != want {
				t.Fatalf("Latest without the other counters = %+v, %v, %v; want them zero", got, found, err)
			}
			overwriteOnly(t, store, record+stored+`}`)
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err == nil || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want an error and no record", got, found, err)
			}
			if list, err := results.List(ctx, formatTenant); err != nil || len(list) != 0 {
				t.Fatalf("List = %+v, %v; want no record", list, err)
			}
		})
	}
}

// A stored record that does not decode is an error to Latest and Get, never a
// result; List leaves it out and a new result replaces it.
func TestResults_RefusesARecordThatDoesNotDecode(t *testing.T) {
	ctx := context.Background()
	version := appraisal.ResultFormatVersion
	for name, data := range map[string]string{
		"not JSON":                `{`,
		"no result":               `{"subject":"s","quote_clock":{}}`,
		"version of another type": `{"result":{"format_version":"1"}}`,
		"result of another type":  fmt.Sprintf(`{"result":{"format_version":%d,"id":7}}`, version),
		"subject of another type": fmt.Sprintf(`{"subject":7,"result":{"format_version":%d}}`, version),
	} {
		t.Run("record, "+name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("old"), appraisal.QuoteClock{Clock: 200}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, data)
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err == nil || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want an error and no record", got, found, err)
			}
			if list, err := results.List(ctx, formatTenant); err != nil || len(list) != 0 {
				t.Fatalf("List = %+v, %v; want no record", list, err)
			}
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("new"), appraisal.QuoteClock{Clock: 100}); err != nil {
				t.Fatal(err)
			}
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); err != nil || !found || got.Result.ID != "new" {
				t.Fatalf("Latest = %+v, %v, %v; want the new record", got, found, err)
			}
		})
	}
	for name, data := range map[string]string{
		"not JSON":                `{`,
		"version of another type": `{"format_version":"1"}`,
		"result of another type":  fmt.Sprintf(`{"format_version":%d,"id":7}`, version),
	} {
		t.Run("kept result, "+name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Keep(ctx, formatTenant, currentResult("r1")); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, data)
			if got, found, err := results.Get(ctx, formatTenant, "r1"); err == nil || found || got != nil {
				t.Fatalf("Get = %+v, %v, %v; want an error and no result", got, found, err)
			}
		})
	}
}

// otherSpellings are stored results whose format version has another spelling
// than the exact member name. encoding/json would take each for the member.
func otherSpellings() map[string]string {
	current, next := appraisal.ResultFormatVersion, appraisal.ResultFormatVersion+1
	return map[string]string{
		"only another spelling":                fmt.Sprintf(`{"FORMAT_VERSION":%d,"id":"r1"}`, current),
		"only a spelling outside ASCII":        fmt.Sprintf(`{"format_ver\u017fion":%d,"id":"r1"}`, current),
		"unsupported, then current in another": fmt.Sprintf(`{"format_version":%d,"FORMAT_VERSION":%d,"id":"r1"}`, next, current),
		"current in another, then unsupported": fmt.Sprintf(`{"FORMAT_VERSION":%d,"format_version":%d,"id":"r1"}`, current, next),
		"current, then unsupported in another": fmt.Sprintf(`{"format_version":%d,"FORMAT_VERSION":%d,"id":"r1"}`, current, next),
		"unsupported in another, then current": fmt.Sprintf(`{"FORMAT_VERSION":%d,"format_version":%d,"id":"r1"}`, next, current),
		"current, then current in another":     fmt.Sprintf(`{"format_version":%d,"Format_Version":%d,"id":"r1"}`, current, current),
	}
}

// The format version counts under its exact member name only, and a result
// that has it under another spelling is refused, whatever the order of the
// two and whatever version each names.
func TestResults_RefusesAnotherSpellingOfTheFormatVersion(t *testing.T) {
	ctx := context.Background()
	for name, data := range otherSpellings() {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Keep(ctx, formatTenant, currentResult("r1")); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, data)
			if got, found, err := results.Get(ctx, formatTenant, "r1"); !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Errorf("Get = %+v, %v, %v; want ErrUnsupportedResultFormat and no result", got, found, err)
			}

			store = appraisaltest.NewMemoryStore()
			results = newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{Clock: 1}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, `{"subject":"s","result":`+data+`,"quote_clock":{"clock":1}}`)
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Errorf("Latest = %+v, %v, %v; want ErrUnsupportedResultFormat and no record", got, found, err)
			}
		})
	}
}

// The members of the record around the result count under their exact names
// only too: a second spelling could put another result or another clock in
// place of the one the exact name holds.
func TestResults_RefusesAnotherSpellingOfARecordMember(t *testing.T) {
	ctx := context.Background()
	current := fmt.Sprintf(`{"format_version":%d,"id":"r1"}`, appraisal.ResultFormatVersion)
	next := fmt.Sprintf(`{"format_version":%d,"id":"r2"}`, appraisal.ResultFormatVersion+1)
	for name, data := range map[string]string{
		"result only in another spelling": `{"subject":"s","RESULT":` + current + `,"quote_clock":{"clock":1}}`,
		"result in a second spelling":     `{"subject":"s","result":` + next + `,"RESULT":` + current + `,"quote_clock":{"clock":1}}`,
		"clock in a second spelling":      `{"subject":"s","result":` + current + `,"quote_clock":{"clock":2},"Quote_Clock":{"clock":1}}`,
		"count in a second spelling":      `{"subject":"s","result":` + current + `,"quote_clock":{"clock":2,"Clock":1}}`,
		"subject in a second spelling":    `{"subject":"s","Subject":"u","result":` + current + `,"quote_clock":{"clock":1}}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			if err := results.Record(ctx, formatTenant, akPEM, currentResult("r1"), appraisal.QuoteClock{Clock: 1}); err != nil {
				t.Fatal(err)
			}
			overwriteOnly(t, store, data)
			if got, found, err := results.Latest(ctx, formatTenant, akPEM); !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Fatalf("Latest = %+v, %v, %v; want ErrUnsupportedResultFormat and no record", got, found, err)
			}
			if list, err := results.List(ctx, formatTenant); err != nil || len(list) != 0 {
				t.Fatalf("List = %+v, %v; want no record", list, err)
			}
		})
	}
}

// overwriteOnly replaces the only record in store with data.
func overwriteOnly(t *testing.T, store *appraisaltest.MemoryStore, data string) {
	t.Helper()
	ctx := context.Background()
	records, err := store.Scan(ctx, "")
	if err != nil || len(records) != 1 {
		t.Fatalf("Scan = %d records, %v; want 1", len(records), err)
	}
	for key := range records {
		if err := store.Put(ctx, key, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
}

// signedLayerToken is a compact JWS whose payload carries jti and layer;
// GetLayer reads it without verifying, so the signature is a placeholder.
func signedLayerToken(jti, layer string) string {
	return signedPayloadToken(`{"jti":"` + jti + `","layer":"` + layer + `"}`)
}

// signedPayloadToken is a compact JWS of payload with a placeholder signature.
func signedPayloadToken(payload string) string {
	return "eyJhbGciOiJFUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
}

// GetLayer finds a layer by the appraisal identifier in its jti only: a
// token that names the layer under any other jti is not that layer's result,
// whether or not another token of the record carries the identifier.
func TestResults_GetLayerNeedsTheAppraisalInTheID(t *testing.T) {
	ctx := context.Background()
	const id = "0102030405060708090a0b0c0d0e0f10"
	hardware := signedLayerToken(appraisal.LayerResultID(id, "hardware"), "hardware")
	boot := signedLayerToken("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "boot")
	for name, tokens := range map[string][]string{
		"alone":                  {boot},
		"beside a current layer": {boot, hardware},
	} {
		t.Run(name, func(t *testing.T) {
			results := newResults(t, appraisaltest.NewMemoryStore())
			kept := currentResult(id)
			kept.Results = tokens
			if err := results.Keep(ctx, formatTenant, kept); err != nil {
				t.Fatalf("Keep: %v", err)
			}
			if got, found, err := results.GetLayer(ctx, formatTenant, id, "boot"); err != nil || found || got != nil {
				t.Fatalf("GetLayer boot under a random jti = %+v, %v, %v; want none", got, found, err)
			}
			got, found, err := results.GetLayer(ctx, formatTenant, id, "hardware")
			if len(tokens) == 1 {
				if err != nil || found || got != nil {
					t.Fatalf("GetLayer hardware = %+v, %v, %v; want none", got, found, err)
				}
				return
			}
			if err != nil || !found || len(got.Results) != 1 || got.Results[0] != hardware {
				t.Fatalf("GetLayer hardware = %+v, %v, %v; want the one hardware token", got, found, err)
			}
		})
	}
}

// A record kept under the layer's own identifier is that layer only by the
// jti of its signed result: without it the layer is read from the record of
// the whole appraisal, and is not found when that has none either.
func TestResults_GetLayerChecksTheTokenUnderTheLayerKey(t *testing.T) {
	ctx := context.Background()
	const id = "0102030405060708090a0b0c0d0e0f10"
	layerID := appraisal.LayerResultID(id, "vm")
	vm := signedLayerToken(layerID, "vm")
	other := signedLayerToken(appraisal.LayerResultID("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "vm"), "vm")
	boot := signedLayerToken(appraisal.LayerResultID(id, "boot"), "boot")
	for _, tc := range []struct {
		name   string
		layer  []string // the tokens kept under the layer's identifier
		whole  []string // the tokens kept under the appraisal's, if any
		wantID string   // the record the layer is read from, "" for none
	}{
		{"its token", []string{vm}, nil, layerID},
		{"its token beside others", []string{other, vm, boot}, nil, layerID},
		{"its token in both records", []string{vm}, []string{boot, vm}, layerID},
		{"token of another appraisal", []string{other}, nil, ""},
		{"token of another layer", []string{boot}, nil, ""},
		{"no token", nil, nil, ""},
		{"token of another appraisal, layer in the whole record", []string{other}, []string{boot, vm}, id},
		{"no token, layer in the whole record", nil, []string{boot, vm}, id},
		{"no token, layer in neither", nil, []string{boot}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := newResults(t, appraisaltest.NewMemoryStore())
			kept := currentResult(layerID)
			kept.Results = tc.layer
			if err := results.Keep(ctx, formatTenant, kept); err != nil {
				t.Fatalf("Keep the layer: %v", err)
			}
			if tc.whole != nil {
				whole := currentResult(id)
				whole.Results = tc.whole
				if err := results.Keep(ctx, formatTenant, whole); err != nil {
					t.Fatalf("Keep the appraisal: %v", err)
				}
			}
			got, found, err := results.GetLayer(ctx, formatTenant, id, "vm")
			if tc.wantID == "" {
				if err != nil || found || got != nil {
					t.Fatalf("GetLayer = %+v, %v, %v; want none", got, found, err)
				}
				return
			}
			if err != nil || !found || got.ID != tc.wantID || len(got.Results) != 1 || got.Results[0] != vm {
				t.Fatalf("GetLayer = %+v, %v, %v; want the one vm token of record %s", got, found, err, tc.wantID)
			}
		})
	}
}

// The identifier of a layer's token counts under the exact member name jti
// only: a payload with another spelling of it names no layer, whatever the
// order of the two and whatever each holds, so the layer is read from the
// record of the whole appraisal or not found.
func TestResults_GetLayerRefusesAnotherSpellingOfTheID(t *testing.T) {
	ctx := context.Background()
	const id = "0102030405060708090a0b0c0d0e0f10"
	layerID := appraisal.LayerResultID(id, "vm")
	otherID := appraisal.LayerResultID("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "vm")
	vm := signedLayerToken(layerID, "vm")
	for name, payload := range map[string]string{
		"only another spelling":                `{"JTI":"` + layerID + `","layer":"vm"}`,
		"the layer, then another in JTI":       `{"jti":"` + layerID + `","JTI":"` + otherID + `","layer":"vm"}`,
		"another in JTI, then the layer":       `{"JTI":"` + otherID + `","jti":"` + layerID + `","layer":"vm"}`,
		"another, then the layer in JTI":       `{"jti":"` + otherID + `","JTI":"` + layerID + `","layer":"vm"}`,
		"the layer in JTI, then another":       `{"JTI":"` + layerID + `","jti":"` + otherID + `","layer":"vm"}`,
		"the layer, then the layer in Jti too": `{"jti":"` + layerID + `","Jti":"` + layerID + `","layer":"vm"}`,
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
