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
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// recordMap is a registry held in memory.
type recordMap map[Ref]Record

func (m recordMap) Lookup(_ context.Context, ref Ref) (Record, error) {
	rec, ok := m[ref]
	if !ok {
		return Record{}, ErrRecordNotFound
	}
	return rec, nil
}

// lookupFunc is a registry that answers every lookup the same way.
type lookupFunc func(Ref) (Record, error)

func (f lookupFunc) Lookup(_ context.Context, ref Ref) (Record, error) { return f(ref) }

func holding(rec Record) recordMap { return recordMap{rec.Ref: rec} }

func measuredTie() Tie {
	return Tie{Class: claims.ClassMeasured, Model: "EX9670", FirmwareVersion: "17.12"}
}

func endorsedTie() Tie {
	return Tie{Class: claims.ClassEndorsed, Provider: "Example Cloud"}
}

// wantRefused fails unless Check refuses the claim with target and hands out
// no record.
func wantRefused(t *testing.T, records Records, claim Claim, target error) {
	t.Helper()
	rec, err := Check(t.Context(), records, claim)
	if !errors.Is(err, target) {
		t.Fatalf("Check(%+v) = %v, want %v", claim, err, target)
	}
	if !reflect.DeepEqual(rec, Record{}) {
		t.Fatalf("Check(%+v) refused the claim but returned the record %+v", claim, rec)
	}
}

func TestCheck_RefusesNoCertificateNumber(t *testing.T) {
	for _, number := range []string{"", " ", "\t\n"} {
		rec := activeRecord()
		rec.CertificateNumber = number
		// The claim is refused before the registry is asked, so no answer of
		// the registry can stand in for the missing number.
		records := lookupFunc(func(ref Ref) (Record, error) {
			t.Errorf("the registry was asked for %+v", ref)
			return rec, nil
		})
		wantRefused(t, records, Claim{Ref: rec.Ref, Tie: measuredTie()}, ErrNoCertificateNumber)
	}
}

func TestCheck_RefusesUnknownRecord(t *testing.T) {
	rec := activeRecord()
	records := holding(rec)
	for _, ref := range []Ref{
		{Scheme: SchemeFIPS1403, CertificateNumber: "4735"},
		{Scheme: SchemeCommonCriteria, CertificateNumber: rec.CertificateNumber},
		{CertificateNumber: rec.CertificateNumber},
	} {
		wantRefused(t, records, Claim{Ref: ref, Tie: measuredTie()}, ErrRecordNotFound)
	}

	claim := Claim{Ref: rec.Ref, Tie: measuredTie()}
	wantRefused(t, nil, claim, ErrRecordNotFound)

	other := activeRecord()
	other.CertificateNumber = "4735"
	wantRefused(t, lookupFunc(func(Ref) (Record, error) { return other, nil }), claim, ErrRecordNotFound)
	wantRefused(t, lookupFunc(func(Ref) (Record, error) { return Record{}, nil }), claim, ErrRecordNotFound)

	// The same number in another scheme is another certificate.
	otherScheme := activeRecord()
	otherScheme.Scheme = SchemeCommonCriteria
	wantRefused(t, lookupFunc(func(Ref) (Record, error) { return otherScheme, nil }), claim, ErrRecordNotFound)
}

func TestCheck_RefusesWhenTheLookupFails(t *testing.T) {
	errDown := errors.New("registry unreadable")
	records := lookupFunc(func(Ref) (Record, error) { return activeRecord(), errDown })
	wantRefused(t, records, Claim{Ref: activeRecord().Ref, Tie: measuredTie()}, errDown)
}

func TestCheck_RefusesEveryStatusButActive(t *testing.T) {
	for _, status := range []Status{StatusHistorical, StatusRevoked, "", "Active", "pending"} {
		rec := activeRecord()
		rec.Status = status
		wantRefused(t, holding(rec), Claim{Ref: rec.Ref, Tie: measuredTie()}, ErrRecordNotActive)
	}
}

func TestCheck_RefusesAnActiveRecordPastItsSunset(t *testing.T) {
	for _, sunset := range []time.Time{time.Now().AddDate(0, 0, -2), {}} {
		rec := activeRecord()
		rec.Sunset = sunset
		wantRefused(t, holding(rec), Claim{Ref: rec.Ref, Tie: measuredTie()}, ErrRecordNotActive)
	}
}

func TestCheck_RefusesAnIncompleteRecord(t *testing.T) {
	rec := activeRecord()
	rec.Source = ""
	got, err := Check(t.Context(), holding(rec), Claim{Ref: rec.Ref, Tie: measuredTie()})
	if err == nil || !strings.Contains(err.Error(), "no source") {
		t.Fatalf("Check() = %v, want a refusal that says the record has no source", err)
	}
	if !reflect.DeepEqual(got, Record{}) {
		t.Fatalf("Check() refused the claim but returned the record %+v", got)
	}
}

func TestCheck_RefusesClaimWithoutTie(t *testing.T) {
	rec := activeRecord()
	tests := []struct {
		name string
		tie  Tie
	}{
		{"no tie", Tie{}},
		{"no class", Tie{Model: "EX9670", FirmwareVersion: "17.12"}},
		{"verified class", Tie{Class: claims.ClassVerified, Model: "EX9670", FirmwareVersion: "17.12"}},
		{"declared class", Tie{Class: claims.ClassDeclared, Provider: "Example Cloud"}},
		{"measured without model", Tie{Class: claims.ClassMeasured, FirmwareVersion: "17.12"}},
		{"measured without firmware version", Tie{Class: claims.ClassMeasured, Model: "EX9670"}},
		{"measured by a provider", Tie{Class: claims.ClassMeasured, Provider: "Example Cloud"}},
		{"measured and a provider", Tie{Class: claims.ClassMeasured, Model: "EX9670", FirmwareVersion: "17.12", Provider: "Example Cloud"}},
		{"endorsed without provider", Tie{Class: claims.ClassEndorsed}},
		{"endorsed by a blank provider", Tie{Class: claims.ClassEndorsed, Provider: " "}},
		{"endorsed with a model", Tie{Class: claims.ClassEndorsed, Provider: "Example Cloud", Model: "EX9670"}},
		{"endorsed with a firmware version", Tie{Class: claims.ClassEndorsed, Provider: "Example Cloud", FirmwareVersion: "17.12"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wantRefused(t, holding(rec), Claim{Ref: rec.Ref, Tie: tt.tie}, ErrNoTie)
		})
	}
}

// A revision drops the tested version and keeps the certificate active.
func TestCheck_RefusesMeasuredTieToDroppedVersion(t *testing.T) {
	tested := TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware}
	rec := testedRecord(tested, TestedVersion{Model: ekModel, FirmwareVersion: "id:00070056"})
	tie, err := MeasuredTie(ekCertificate(t, ekModel, ekFirmware), claims.RootHardwareRooted, rec)
	if err != nil {
		t.Fatalf("MeasuredTie() = %v", err)
	}
	records := holding(rec)
	claim := Claim{Ref: rec.Ref, Tie: tie}
	if _, err := Check(t.Context(), records, claim); err != nil {
		t.Fatalf("Check() refused the tie before the version was dropped: %v", err)
	}

	records[rec.Ref] = testedRecord(
		TestedVersion{Model: ekModel, FirmwareVersion: "id:00070056"},
		TestedVersion{Model: "EX 9672", FirmwareVersion: ekFirmware},
	)
	wantRefused(t, records, claim, ErrNotTested)

	if _, err := Check(t.Context(), records, Claim{Ref: rec.Ref, Tie: endorsedTie()}); err != nil {
		t.Fatalf("Check() refused an endorsed tie to the same record: %v", err)
	}
}

func TestCheck_ActiveRecordPasses(t *testing.T) {
	want := activeRecord()
	for _, tie := range []Tie{measuredTie(), endorsedTie()} {
		got, err := Check(t.Context(), holding(want), Claim{Ref: want.Ref, Tie: tie})
		if err != nil {
			t.Fatalf("Check() with a tie of class %s = %v", tie.Class, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("Check() = %+v, want %+v", got, want)
		}
	}
}

func TestCheck_ReturnsACopyOfTheRecord(t *testing.T) {
	records := holding(activeRecord())
	claim := Claim{Ref: activeRecord().Ref, Tie: measuredTie()}
	first, err := Check(t.Context(), records, claim)
	if err != nil {
		t.Fatalf("Check() = %v", err)
	}
	first.TestedVersions[0].FirmwareVersion = "edited by the caller"

	second, err := Check(t.Context(), records, claim)
	if err != nil {
		t.Fatalf("second Check() = %v", err)
	}
	if want := activeRecord().TestedVersions; !reflect.DeepEqual(second.TestedVersions, want) {
		t.Fatalf("tested versions after an edit of the first result = %+v, want %+v", second.TestedVersions, want)
	}
}
