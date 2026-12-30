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
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// TestStoredResultGolden_WithoutIMAList pins the stored form of a result
// whose appraisal was given no IMA list: Keep writes the golden bytes, which
// name no IMA claim at all, and Get reads the committed golden back with both
// claims nil. The golden is regenerated with -update-stored-result.
func TestStoredResultGolden_WithoutIMAList(t *testing.T) {
	ctx := context.Background()
	fixture := storedResultFixture()
	fixture.IMAMeasurements, fixture.IMAPolicyExceptions = nil, nil

	store := appraisaltest.NewMemoryStore()
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	if err := results.Keep(ctx, storedResultTenant, fixture); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	key, written := onlyRecord(t, store)
	golden := storedGolden(t, filepath.Join("testdata", "stored-format", "appraisal-result-without-ima-v1.json"), written)
	if bytes.Contains(golden, []byte("ima_")) {
		t.Errorf("a result without an IMA list stores an IMA claim: %s", golden)
	}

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
	if !reflect.DeepEqual(got, fixture) {
		t.Errorf("the golden reads back as\n %+v\nwant\n %+v", got, fixture)
	}
}
