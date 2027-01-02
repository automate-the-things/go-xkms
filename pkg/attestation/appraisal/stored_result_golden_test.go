// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// The stored appraisal result (AttestationResult, format_version
// ResultFormatVersion) is a stored format (SPEC row public-surface-stability):
// Results.Keep writes it under its id and Results.Record writes it inside a
// ResultRecord as the latest of an attestation key, and later code reads
// both back (Get, GetLayer, Latest, List). The goldens are the bytes those
// writers store for a fixture that sets every field; they are regenerated
// with -update.

var updateStoredResultGolden = flag.Bool("update-stored-result", false, "rewrite the stored appraisal-result goldens")

var (
	storedResultGoldenPath = filepath.Join("testdata", "stored-format", "appraisal-result-v1.json")
	storedRecordGoldenPath = filepath.Join("testdata", "stored-format", "appraisal-result-record-v1.json")
)

const storedResultTenant = "acme"

var storedResultAK = []byte("stored-result-golden-ak")

var storedResultClock = appraisal.QuoteClock{ResetCount: 2, RestartCount: 3, Clock: 4242}

func storedResultFixture() *appraisal.AttestationResult {
	at := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	register, position := uint32(4), uint32(1)
	return &appraisal.AttestationResult{
		ID:                   "golden-appraisal",
		FormatVersion:        appraisal.ResultFormatVersion,
		PlatformClass:        appraisal.PlatformClassTPM,
		RootClass:            claims.RootHardwareRooted,
		Verified:             true,
		CryptographicFailure: true,
		Checks: []appraisal.AppraisalCheck{
			{Name: "quote-signature", Outcome: appraisal.AppraisalPass, Reason: "golden reason"},
		},
		ReferenceValues: "golden-reference-values",
		ManifestID:      "golden-manifest",
		Signer:          "golden-signer",
		BaselineSource:  "signed",
		TrustAnchor:     "golden-anchor",
		TrustRootLists: []truststore.RootListPosition{
			{Purpose: truststore.PurposeGeneral, Authority: "aa11", Sequence: 7, Digest: "bb22", IssuedAt: at},
		},
		BootState:      "verified",
		KeyOrigin:      "generated",
		FirmwareStages: appraisal.StageList{{Stage: "firmware", Class: "endorsed", Report: "golden-report"}},
		BootStages: appraisal.StageList{
			{Stage: "bootloader", Class: "measured", Register: &register, Position: &position, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0x5a}, 32)},
		},
		UEFIFirmware: appraisal.StageList{
			{Stage: "secure-boot", Class: "measured", Register: &register, Position: &position, Algorithm: "sha256", Digest: bytes.Repeat([]byte{0x5b}, 32), Contents: []byte{1}},
		},
		UEFIBoot:    appraisal.StageList{{Class: "unclassified", Register: &register}},
		AppraisedAt: at,
		Results:     []string{"golden.layer.token"},
		LaunchEntries: []appraisal.LaunchEntry{
			{ImageDigest: "sha256:01", ConfigDigest: "sha256:02", PolicyDigest: "sha256:03", TrustLabel: "golden-label", AllowUnsigned: "golden-grant", PCR: 15, Bank: "sha256"},
		},
		PolicyExceptions: []appraisal.PolicyException{
			{Kind: "allow-unsigned", Grant: "golden-grant", ImageDigest: "sha256:01"},
		},
		LaunchCoverage: appraisal.LaunchCoverageSinceBoot,
		IMAMeasurements: &appraisal.IMAMeasurements{
			Class: "measured", Unanchored: true, Entries: 9, Proven: 8, Unjudged: 1, OtherRegister: 1,
			Matched: 2, Excused: 1, BootAggregate: "matched",
			Forged: []string{"/usr/bin/forged"}, Unknown: []string{"/usr/bin/unknown"}, Uncompared: []string{"/usr/bin/uncompared"},
			Violations: 1, ViolationPathsListed: []string{"/var/log/violated"}, Omitted: 1, UnsupportedTemplate: "ima-buf",
		},
		IMAPolicyExceptions: []string{"/var/lib/data/"},
		Placement: &appraisal.Placement{
			Outcome: appraisal.AppraisalPass, Detail: "golden detail",
			InfrastructureProvider: "gcp", Region: "us-west1", Zone: "us-west1-a", InstanceFamily: "n2",
		},
	}
}

// TestStoredResultGolden_FixtureSetsEveryField keeps the goldens complete: a
// field added to AttestationResult and left out of the fixture would be a
// stored field no golden pins.
func TestStoredResultGolden_FixtureSetsEveryField(t *testing.T) {
	v := reflect.ValueOf(*storedResultFixture())
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsZero() {
			t.Errorf("the stored-result fixture leaves %s unset", v.Type().Field(i).Name)
		}
	}
}

// onlyRecord returns the one key and value a store holds.
func onlyRecord(t *testing.T, store *appraisaltest.MemoryStore) (string, []byte) {
	t.Helper()
	all, err := store.Scan(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 {
		t.Fatalf("the store holds %d records, want 1", len(all))
	}
	for k, v := range all {
		return k, v
	}
	return "", nil
}

// storedGolden compares written with the golden at path, rewriting it under
// -update-stored-result, and returns the committed golden.
func storedGolden(t *testing.T, path string, written []byte) []byte {
	t.Helper()
	if *updateStoredResultGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(append([]byte(nil), written...), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update-stored-result): %v", path, err)
	}
	golden = bytes.TrimSuffix(golden, []byte("\n"))
	if !bytes.Equal(written, golden) {
		t.Errorf("the stored form changed:\n got  %s\n want %s", written, golden)
	}
	return golden
}

// TestStoredResultGolden_KeepAndGet requires Keep to write the golden bytes
// and Get to read the committed golden back as the fixture, every field
// recovered.
func TestStoredResultGolden_KeepAndGet(t *testing.T) {
	ctx := context.Background()
	fixture := storedResultFixture()

	store := appraisaltest.NewMemoryStore()
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := results.Keep(ctx, storedResultTenant, fixture); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	key, written := onlyRecord(t, store)
	golden := storedGolden(t, storedResultGoldenPath, written)

	reader := appraisaltest.NewMemoryStore()
	if err := reader.Put(ctx, key, golden); err != nil {
		t.Fatal(err)
	}
	readResults, err := appraisal.NewResults(reader)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := readResults.Get(ctx, storedResultTenant, fixture.ID)
	if err != nil || !found {
		t.Fatalf("Get of the golden: found=%v err=%v", found, err)
	}
	if got.FormatVersion != appraisal.ResultFormatVersion {
		t.Errorf("format_version = %d, want %d", got.FormatVersion, appraisal.ResultFormatVersion)
	}
	if !reflect.DeepEqual(got, fixture) {
		t.Errorf("the golden reads back as\n %+v\nwant\n %+v", got, fixture)
	}
}

// TestStoredResultGolden_RecordAndLatest requires Record to write the golden
// ResultRecord bytes and Latest to read the committed golden back as the
// fixture with its subject and quote clock.
func TestStoredResultGolden_RecordAndLatest(t *testing.T) {
	ctx := context.Background()
	fixture := storedResultFixture()

	store := appraisaltest.NewMemoryStore()
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := results.Record(ctx, storedResultTenant, storedResultAK, fixture, storedResultClock); err != nil {
		t.Fatalf("Record: %v", err)
	}
	key, written := onlyRecord(t, store)
	golden := storedGolden(t, storedRecordGoldenPath, written)

	reader := appraisaltest.NewMemoryStore()
	if err := reader.Put(ctx, key, golden); err != nil {
		t.Fatal(err)
	}
	readResults, err := appraisal.NewResults(reader)
	if err != nil {
		t.Fatal(err)
	}
	got, found, err := readResults.Latest(ctx, storedResultTenant, storedResultAK)
	if err != nil || !found {
		t.Fatalf("Latest of the golden: found=%v err=%v", found, err)
	}
	want := appraisal.ResultRecord{Subject: appraisal.AttestationSubject(storedResultAK), Result: *fixture, QuoteClock: storedResultClock}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("the golden record reads back as\n %+v\nwant\n %+v", *got, want)
	}
}

// TestStoredResultGolden_RenamedFieldIsCaught shows the read-back check is
// not vacuous: the committed golden with one stored field renamed no longer
// reads back as the fixture.
func TestStoredResultGolden_RenamedFieldIsCaught(t *testing.T) {
	ctx := context.Background()
	golden, err := os.ReadFile(storedResultGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v", storedResultGoldenPath, err)
	}
	for _, field := range []string{`"format_version"`, `"root_class"`, `"boot_stages"`, `"policy_exceptions"`} {
		if bytes.Count(golden, []byte(field)) != 1 {
			t.Fatalf("the golden does not hold %s exactly once", field)
		}
		renamed := bytes.Replace(golden, []byte(field), []byte(`"x_`+field[1:]), 1)

		store := appraisaltest.NewMemoryStore()
		results, err := appraisal.NewResults(store)
		if err != nil {
			t.Fatal(err)
		}
		if err := results.Keep(ctx, storedResultTenant, storedResultFixture()); err != nil {
			t.Fatal(err)
		}
		key, _ := onlyRecord(t, store)
		if err := store.Put(ctx, key, renamed); err != nil {
			t.Fatal(err)
		}
		got, found, err := results.Get(ctx, storedResultTenant, storedResultFixture().ID)
		if field == `"format_version"` {
			// Without its version the record is refused, not read.
			if !errors.Is(err, appraisal.ErrUnsupportedResultFormat) || found || got != nil {
				t.Errorf("Get of the golden with %s renamed = %+v, %v, %v; want ErrUnsupportedResultFormat", field, got, found, err)
			}
			continue
		}
		if err != nil || !found {
			t.Fatalf("Get: found=%v err=%v", found, err)
		}
		if reflect.DeepEqual(got, storedResultFixture()) {
			t.Errorf("the golden with %s renamed still reads back as the fixture", field)
		}
	}
}
