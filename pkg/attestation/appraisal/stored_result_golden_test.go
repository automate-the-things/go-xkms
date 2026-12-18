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
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// The stored appraisal, appraisal.AttestationResult as Results.Keep writes it
// and Results.Get reads it back, is a stored format (SPEC row
// public-surface-stability, docs/release/compatibility.md). Its version is
// appraisal.ResultFormatVersion, carried in the "format_version" field. It is
// a different format from the signed per-layer results (results.Result JWS
// payloads), which have no format_version field and their own golden.
var updateStoredResultGolden = flag.Bool("update", false,
	"regenerate the stored-appraisal golden fixture under testdata/stored-format")

const (
	storedResultGoldenPath   = "testdata/stored-format/attestation-appraisal-v1.json"
	storedResultGoldenTenant = "golden"
	storedResultGoldenID     = "appraisal-golden-1"
)

// storedResultGoldenTime is the fixed time of every timestamp in the fixture.
var storedResultGoldenTime = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// goldenStoredResult is the version-1 appraisal the fixture holds: every
// field of the stored form is set, so a renamed or dropped JSON field shows
// as a difference on read.
func goldenStoredResult() *appraisal.AttestationResult {
	return &appraisal.AttestationResult{
		ID:                   storedResultGoldenID,
		FormatVersion:        1,
		PlatformClass:        appraisal.PlatformClassTPM,
		Verified:             true,
		CryptographicFailure: false,
		Checks: []appraisal.AppraisalCheck{
			{Name: "quote-signature", Outcome: appraisal.AppraisalPass},
			{Name: "launch-log", Outcome: appraisal.AppraisalSkipped, Reason: "no launch log"},
		},
		ReferenceValues: "rv-golden",
		ManifestID:      "manifest-golden",
		Signer:          "signer-golden",
		BaselineSource:  appraisal.BaselineSourceSigned,
		TrustAnchor:     "anchor-golden",
		TrustRootLists: []truststore.RootListPosition{{
			Purpose:   truststore.PurposeTPMManufacturer,
			Authority: "aa",
			Sequence:  7,
			Digest:    "bb",
			IssuedAt:  storedResultGoldenTime,
		}},
		BootState:   "verified",
		KeyOrigin:   "generated",
		AppraisedAt: storedResultGoldenTime,
		Results:     []string{"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"},
		LaunchEntries: []appraisal.LaunchEntry{{
			ImageDigest:   "sha256:11",
			ConfigDigest:  "sha256:22",
			PolicyDigest:  "sha256:33",
			TrustLabel:    "workload-golden",
			AllowUnsigned: "grant-golden",
			PCR:           23,
			Bank:          "sha256",
		}},
		PolicyExceptions: []appraisal.PolicyException{{
			Kind:        appraisal.PolicyExceptionAllowUnsigned,
			Grant:       "grant-golden",
			ImageDigest: "sha256:11",
		}},
	}
}

// storedResultGoldenKey is the store key Keep files the golden result under.
func storedResultGoldenKey() string {
	return storedResultGoldenTenant + "/result-id/" + storedResultGoldenID
}

// TestStoredResultGolden_KeepWritesTheGoldenRecord proves Keep still writes
// the committed version-1 bytes for the golden appraisal.
func TestStoredResultGolden_KeepWritesTheGoldenRecord(t *testing.T) {
	ctx := context.Background()
	store := appraisaltest.NewMemoryStore()
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := results.Keep(ctx, storedResultGoldenTenant, goldenStoredResult()); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	written, found, err := store.Get(ctx, storedResultGoldenKey())
	if err != nil || !found {
		t.Fatalf("kept result not under %q: found %v, err %v", storedResultGoldenKey(), found, err)
	}
	if *updateStoredResultGolden {
		if err := os.MkdirAll(filepath.Dir(storedResultGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(storedResultGoldenPath, append(written, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readStoredResultGolden(t)
	if !bytes.Equal(written, golden) {
		t.Fatalf("Keep no longer writes the version-1 stored appraisal:\n got %s\nwant %s", written, golden)
	}
}

// TestStoredResultGolden_GetReadsTheCommittedRecord stores the committed
// version-1 bytes as they would sit in a deployment and reads them back
// through Results.Get: a renamed JSON field loses data here even when the
// signed-result golden and the protobuf check pass.
func TestStoredResultGolden_GetReadsTheCommittedRecord(t *testing.T) {
	ctx := context.Background()
	store := appraisaltest.NewMemoryStore()
	if err := store.Put(ctx, storedResultGoldenKey(), readStoredResultGolden(t)); err != nil {
		t.Fatal(err)
	}
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := results.Get(ctx, storedResultGoldenTenant, storedResultGoldenID)
	if err != nil || !found {
		t.Fatalf("Get of the committed appraisal: found %v, err %v", found, err)
	}
	if got.FormatVersion != 1 {
		t.Fatalf("format_version = %d, want 1", got.FormatVersion)
	}
	if appraisal.ResultFormatVersion != 1 {
		t.Fatalf("ResultFormatVersion = %d: a new stored format needs its own golden beside version 1",
			appraisal.ResultFormatVersion)
	}
	want := goldenStoredResult()
	gotJSON, wantJSON := mustJSON(t, got), mustJSON(t, want)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("the committed version-1 appraisal reads back changed:\n got %s\nwant %s", gotJSON, wantJSON)
	}
	if !got.AppraisedAt.Equal(storedResultGoldenTime) {
		t.Fatalf("appraised_at = %v, want %v", got.AppraisedAt, storedResultGoldenTime)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func readStoredResultGolden(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(storedResultGoldenPath)
	if err != nil {
		t.Fatalf("read %s (run with -update to create it): %v", storedResultGoldenPath, err)
	}
	return bytes.TrimSuffix(data, []byte("\n"))
}
