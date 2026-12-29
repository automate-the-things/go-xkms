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

package validationregistry

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// activeRecord is a complete record that is active for another year.
func activeRecord() Record {
	return Record{
		Ref:            Ref{Scheme: SchemeFIPS1403, CertificateNumber: "4734"},
		Module:         "Example TPM 2.0",
		Vendor:         "Example Semiconductor",
		Level:          "2",
		Status:         StatusActive,
		Sunset:         time.Now().UTC().AddDate(1, 0, 0),
		TestedVersions: []TestedVersion{{Model: "EX9670", FirmwareVersion: "17.12"}},
		Source:         "https://validation.example/certificate/4734",
		DateRead:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestRecord_ValidateNeedsEveryField(t *testing.T) {
	for _, scheme := range []Scheme{SchemeFIPS1403, SchemeCommonCriteria} {
		for _, status := range []Status{StatusActive, StatusHistorical, StatusRevoked} {
			rec := activeRecord()
			rec.Scheme, rec.Status = scheme, status
			if err := rec.Validate(); err != nil {
				t.Fatalf("complete %s record of status %s refused: %v", scheme, status, err)
			}
		}
	}

	tests := []struct {
		name string
		edit func(*Record)
		want string
	}{
		{"no scheme", func(r *Record) { r.Scheme = "" }, "unknown scheme"},
		{"unknown scheme", func(r *Record) { r.Scheme = "fips-140-2" }, "unknown scheme"},
		{"no certificate number", func(r *Record) { r.CertificateNumber = "" }, "no certificate number"},
		{"blank certificate number", func(r *Record) { r.CertificateNumber = " \t" }, "no certificate number"},
		{"no module", func(r *Record) { r.Module = "" }, "no module"},
		{"blank module", func(r *Record) { r.Module = " " }, "no module"},
		{"no vendor", func(r *Record) { r.Vendor = "" }, "no vendor"},
		{"no level", func(r *Record) { r.Level = "" }, "no level"},
		{"no status", func(r *Record) { r.Status = "" }, "unknown status"},
		{"unknown status", func(r *Record) { r.Status = "Active" }, "unknown status"},
		{"no sunset date", func(r *Record) { r.Sunset = time.Time{} }, "no sunset date"},
		{"no tested versions", func(r *Record) { r.TestedVersions = nil }, "no tested versions"},
		{"tested version without model", func(r *Record) {
			r.TestedVersions = append(r.TestedVersions, TestedVersion{FirmwareVersion: "17.13"})
		}, "tested version 1 has no model"},
		{"tested version without firmware version", func(r *Record) {
			r.TestedVersions = append(r.TestedVersions, TestedVersion{Model: "EX9670"})
		}, "tested version 1 has no firmware version"},
		{"no source", func(r *Record) { r.Source = "" }, "no source"},
		{"no date read", func(r *Record) { r.DateRead = time.Time{} }, "no date read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := activeRecord()
			tt.edit(&rec)
			err := rec.Validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Validate() = %v, want an error saying %q", err, tt.want)
			}
		})
	}

	rec := activeRecord()
	rec.CertificateNumber = ""
	if err := rec.Validate(); !errors.Is(err, ErrNoCertificateNumber) {
		t.Fatalf("Validate() = %v, want ErrNoCertificateNumber", err)
	}
}

// TestRecord_ActiveThroughItsSunsetDay pins the edge of the sunset rule: the
// record is active until the sunset day ends in UTC, whatever time of that
// day the date carries.
func TestRecord_ActiveThroughItsSunsetDay(t *testing.T) {
	for _, sunset := range []time.Time{
		time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC),
		time.Date(2026, 9, 30, 15, 4, 5, 0, time.UTC),
		time.Date(2026, 10, 1, 1, 0, 0, 0, time.FixedZone("UTC+2", 2*60*60)),
	} {
		rec := activeRecord()
		rec.Sunset = sunset
		if err := rec.activeAt(time.Date(2026, 9, 30, 23, 59, 59, 999999999, time.UTC)); err != nil {
			t.Fatalf("sunset %s: refused on its sunset day: %v", sunset, err)
		}
		if err := rec.activeAt(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrRecordNotActive) {
			t.Fatalf("sunset %s: the day after = %v, want ErrRecordNotActive", sunset, err)
		}
	}
}
