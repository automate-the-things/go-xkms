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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

const (
	ekModel    = "EX 9670"
	ekFirmware = "id:00070055"
)

// ekCertificate returns an endorsement-key certificate whose subject
// alternative name carries the TCG manufacturer, model and firmware version.
// An empty model or firmware version is left out.
func ekCertificate(t *testing.T, model, firmware string) *x509.Certificate {
	t.Helper()
	var name pkix.RDNSequence
	for _, attr := range []pkix.AttributeTypeAndValue{
		{Type: certstore.OIDTCGAttributeTPMManufacturer, Value: "id:49465800"},
		{Type: certstore.OIDTCGAttributeTPMModel, Value: model},
		{Type: certstore.OIDTCGAttributeTPMVersion, Value: firmware},
	} {
		if attr.Value != "" {
			name = append(name, pkix.RelativeDistinguishedNameSET{attr})
		}
	}
	nameDER, err := asn1.Marshal(name)
	if err != nil {
		t.Fatalf("encode the TCG attributes: %v", err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{
		Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: nameDER, // directoryName
	}})
	if err != nil {
		t.Fatalf("encode the subject alternative name: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate the endorsement key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: certstore.OIDSubjectAltName, Critical: true, Value: san}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the endorsement-key certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse the endorsement-key certificate: %v", err)
	}
	return cert
}

// testedRecord is an active record that lists the given tested versions.
func testedRecord(versions ...TestedVersion) Record {
	rec := activeRecord()
	rec.TestedVersions = versions
	return rec
}

// wantNoTie fails unless a tie was refused with target and none handed out.
func wantNoTie(t *testing.T, tie Tie, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got error %v, want %v", err, target)
	}
	if tie != (Tie{}) {
		t.Fatalf("the tie was refused but returned as %+v", tie)
	}
}

func TestMeasuredTie_FromEKCertificate(t *testing.T) {
	rec := testedRecord(
		TestedVersion{Model: "EX 9665", FirmwareVersion: "id:0005003F"},
		TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware},
	)
	tie, err := MeasuredTie(ekCertificate(t, ekModel, ekFirmware), claims.RootHardwareRooted, rec)
	if err != nil {
		t.Fatalf("MeasuredTie() = %v", err)
	}
	want := Tie{Class: claims.ClassMeasured, Model: ekModel, FirmwareVersion: ekFirmware}
	if tie != want {
		t.Fatalf("MeasuredTie() = %+v, want %+v", tie, want)
	}
	if _, err := Check(t.Context(), holding(rec), Claim{Ref: rec.Ref, Tie: tie}); err != nil {
		t.Fatalf("Check() refused the measured tie: %v", err)
	}
}

func TestMeasuredTie_RefusesPlatformRootedAndVirtual(t *testing.T) {
	ek := ekCertificate(t, ekModel, ekFirmware)
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, root := range []claims.RootClass{claims.RootPlatformRooted, claims.RootVirtual, "", "Hardware-Rooted"} {
		t.Run(string(root), func(t *testing.T) {
			tie, err := MeasuredTie(ek, root, rec)
			wantNoTie(t, tie, err, ErrEKNotHardwareRooted)
		})
	}
}

func TestMeasuredTie_RefusesUntestedVersion(t *testing.T) {
	ek := ekCertificate(t, ekModel, ekFirmware)
	tests := []struct {
		name     string
		versions []TestedVersion
	}{
		{"no tested versions", nil},
		{"another firmware version", []TestedVersion{{Model: ekModel, FirmwareVersion: "id:00070056"}}},
		{"another model", []TestedVersion{{Model: "EX 9672", FirmwareVersion: ekFirmware}}},
		{"model and firmware version of two entries", []TestedVersion{
			{Model: ekModel, FirmwareVersion: "id:00070056"},
			{Model: "EX 9672", FirmwareVersion: ekFirmware},
		}},
		{"another case", []TestedVersion{{Model: "ex 9670", FirmwareVersion: ekFirmware}}},
		{"a prefix", []TestedVersion{{Model: ekModel, FirmwareVersion: "id:0007"}}},
		{"surrounding space", []TestedVersion{{Model: ekModel + " ", FirmwareVersion: ekFirmware}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tie, err := MeasuredTie(ek, claims.RootHardwareRooted, testedRecord(tt.versions...))
			wantNoTie(t, tie, err, ErrNotTested)
		})
	}
}

// The record lists what the certificate reads as, blanks included, so only
// the check for a missing attribute can refuse these.
func TestMeasuredTie_RefusesCertificateWithoutVersion(t *testing.T) {
	tests := []struct {
		name            string
		ek              *x509.Certificate
		model, firmware string
	}{
		{"no certificate", nil, "", ""},
		{"no model", ekCertificate(t, "", ekFirmware), "", ekFirmware},
		{"no firmware version", ekCertificate(t, ekModel, ""), ekModel, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := testedRecord(TestedVersion{Model: tt.model, FirmwareVersion: tt.firmware})
			tie, err := MeasuredTie(tt.ek, claims.RootHardwareRooted, rec)
			wantNoTie(t, tie, err, ErrNoTie)
		})
	}
}

func TestEndorsedTie_NeedsProvider(t *testing.T) {
	for _, provider := range []string{"", " ", "\t\n"} {
		tie, err := EndorsedTie(provider)
		wantNoTie(t, tie, err, ErrNoTie)
	}

	tie, err := EndorsedTie("Example Cloud")
	if err != nil {
		t.Fatalf("EndorsedTie() = %v", err)
	}
	if tie != endorsedTie() {
		t.Fatalf("EndorsedTie() = %+v, want %+v", tie, endorsedTie())
	}
	rec := activeRecord()
	if _, err := Check(t.Context(), holding(rec), Claim{Ref: rec.Ref, Tie: tie}); err != nil {
		t.Fatalf("Check() refused the endorsed tie: %v", err)
	}
}
