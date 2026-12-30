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

// tcgAttr is one attribute of a TCG name.
func tcgAttr(oid asn1.ObjectIdentifier, value string) pkix.AttributeTypeAndValue {
	return pkix.AttributeTypeAndValue{Type: oid, Value: value}
}

func modelAttr(value string) pkix.AttributeTypeAndValue {
	return tcgAttr(certstore.OIDTCGAttributeTPMModel, value)
}

func firmwareAttr(value string) pkix.AttributeTypeAndValue {
	return tcgAttr(certstore.OIDTCGAttributeTPMVersion, value)
}

// directoryName returns the general name that carries attrs in their order,
// followed by the bytes of trailing.
func directoryName(t *testing.T, trailing []byte, attrs ...pkix.AttributeTypeAndValue) asn1.RawValue {
	t.Helper()
	var name pkix.RDNSequence
	for _, attr := range attrs {
		name = append(name, pkix.RelativeDistinguishedNameSET{attr})
	}
	der, err := asn1.Marshal(name)
	if err != nil {
		t.Fatalf("encode the directoryName: %v", err)
	}
	return asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: tagDirectoryName, IsCompound: true, Bytes: append(der, trailing...),
	}
}

// sanExtension returns the subject alternative name that holds names.
func sanExtension(t *testing.T, names ...asn1.RawValue) pkix.Extension {
	t.Helper()
	san, err := asn1.Marshal(names)
	if err != nil {
		t.Fatalf("encode the subject alternative name: %v", err)
	}
	return pkix.Extension{Id: certstore.OIDSubjectAltName, Critical: true, Value: san}
}

// ekCertificate returns an endorsement-key certificate whose subject
// alternative name carries the TCG manufacturer, model and firmware version.
// An empty model or firmware version is left out.
func ekCertificate(t *testing.T, model, firmware string) *x509.Certificate {
	t.Helper()
	attrs := []pkix.AttributeTypeAndValue{tcgAttr(certstore.OIDTCGAttributeTPMManufacturer, "id:49465800")}
	if model != "" {
		attrs = append(attrs, modelAttr(model))
	}
	if firmware != "" {
		attrs = append(attrs, firmwareAttr(firmware))
	}
	return ekCertificateNaming(t, directoryName(t, nil, attrs...))
}

// ekCertificateNaming returns an endorsement-key certificate whose subject
// alternative name holds names.
func ekCertificateNaming(t *testing.T, names ...asn1.RawValue) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate the endorsement key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{sanExtension(t, names...)},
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

// The record lists the pair that the attributes of all names together give, so
// only the rule that one name states both, once, can refuse these.
func TestMeasuredTie_RefusesPairNotStatedByOneName(t *testing.T) {
	model, firmware := modelAttr(ekModel), firmwareAttr(ekFirmware)
	tests := []struct {
		name  string
		names []asn1.RawValue
	}{
		{"split over two names", []asn1.RawValue{directoryName(t, nil, model), directoryName(t, nil, firmware)}},
		{"two names with a pair", []asn1.RawValue{
			directoryName(t, nil, modelAttr("EX 9672"), firmwareAttr("id:00080001")),
			directoryName(t, nil, model, firmware),
		}},
		{"two names with the same pair", []asn1.RawValue{
			directoryName(t, nil, model, firmware), directoryName(t, nil, model, firmware),
		}},
		{"a pair and a name with a model", []asn1.RawValue{
			directoryName(t, nil, model, firmware), directoryName(t, nil, model),
		}},
		{"a repeated model", []asn1.RawValue{directoryName(t, nil, modelAttr("EX 9672"), model, firmware)}},
		{"a repeated firmware version", []asn1.RawValue{
			directoryName(t, nil, model, firmwareAttr("id:00080001"), firmware),
		}},
	}
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tie, err := MeasuredTie(ekCertificateNaming(t, tt.names...), claims.RootHardwareRooted, rec)
			wantNoTie(t, tie, err, ErrNoTie)
		})
	}
}

// The certificates are built without the X.509 parser, which may refuse such
// an extension before MeasuredTie sees it.
func TestMeasuredTie_RefusesNameThatDoesNotDecode(t *testing.T) {
	pair := directoryName(t, nil, modelAttr(ekModel), firmwareAttr(ekFirmware))
	good := sanExtension(t, pair)
	garbage := pkix.Extension{Id: certstore.OIDSubjectAltName, Value: []byte{0x30, 0x05, 0x01}}
	trailing := good
	trailing.Value = append(append([]byte(nil), good.Value...), 0x05, 0x00)
	broken := asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: tagDirectoryName, IsCompound: true, Bytes: []byte{0x30, 0x05, 0x01},
	}
	tests := []struct {
		name       string
		extensions []pkix.Extension
	}{
		{"an extension that does not decode", []pkix.Extension{garbage}},
		{"an extension that does not decode beside a good one", []pkix.Extension{garbage, good}},
		{"bytes after the extension", []pkix.Extension{trailing}},
		{"a name that does not decode beside a good one", []pkix.Extension{sanExtension(t, pair, broken)}},
		{"bytes after the name", []pkix.Extension{sanExtension(t,
			directoryName(t, []byte{0x05, 0x00}, modelAttr(ekModel), firmwareAttr(ekFirmware)))}},
	}
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tie, err := MeasuredTie(&x509.Certificate{Extensions: tt.extensions}, claims.RootHardwareRooted, rec)
			wantNoTie(t, tie, err, ErrNoTie)
		})
	}
}

// constructed returns the universal value with tag that holds the encoding of
// each of fields in turn.
func constructed(t *testing.T, tag int, fields ...any) asn1.RawValue {
	t.Helper()
	value := asn1.RawValue{Tag: tag, IsCompound: true}
	for _, field := range fields {
		der, err := asn1.Marshal(field)
		if err != nil {
			t.Fatalf("encode %v: %v", field, err)
		}
		value.Bytes = append(value.Bytes, der...)
	}
	return value
}

// nameOfSets returns the directoryName that holds each of rdns in turn, whatever
// they encode.
func nameOfSets(t *testing.T, rdns ...any) asn1.RawValue {
	t.Helper()
	name := constructed(t, asn1.TagSequence, constructed(t, asn1.TagSequence, rdns...))
	name.Class, name.Tag = asn1.ClassContextSpecific, tagDirectoryName
	return name
}

// nameOfAttributes returns the directoryName with one relative name for each
// of attrs, whatever they encode.
func nameOfAttributes(t *testing.T, attrs ...asn1.RawValue) asn1.RawValue {
	t.Helper()
	rdns := make([]any, 0, len(attrs))
	for _, attr := range attrs {
		rdns = append(rdns, constructed(t, asn1.TagSet, attr))
	}
	return nameOfSets(t, rdns...)
}

// Each certificate states the tested pair to a decoder that passes over what is
// malformed, so only the strict decoding can refuse it. The certificates are
// built without the X.509 parser, which may refuse them first.
func TestMeasuredTie_RefusesMalformedEncoding(t *testing.T) {
	const extra = "extra"
	commonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	attribute := func(fields ...any) asn1.RawValue { return constructed(t, asn1.TagSequence, fields...) }
	bmp := func(value string) asn1.RawValue {
		var der []byte
		for _, char := range []byte(value) {
			der = append(der, 0, char)
		}
		return asn1.RawValue{Tag: asn1.TagBMPString, Bytes: der}
	}
	model := attribute(certstore.OIDTCGAttributeTPMModel, ekModel)
	firmware := attribute(certstore.OIDTCGAttributeTPMVersion, ekFirmware)
	pair := nameOfAttributes(t, model, firmware)
	primitivePair := pair
	primitivePair.IsCompound = false
	primitiveOther := nameOfAttributes(t, attribute(commonName, "Example TPM"))
	primitiveOther.IsCompound = false

	tests := []struct {
		name    string
		names   []asn1.RawValue
		refused bool
	}{
		{"well formed", []asn1.RawValue{pair}, false},
		{"well formed with BMPStrings", []asn1.RawValue{nameOfAttributes(t,
			attribute(certstore.OIDTCGAttributeTPMModel, bmp(ekModel)),
			attribute(certstore.OIDTCGAttributeTPMVersion, bmp(ekFirmware)))}, false},
		{"a primitive directoryName", []asn1.RawValue{primitivePair}, true},
		{"a primitive directoryName without either attribute", []asn1.RawValue{pair, primitiveOther}, true},
		{"a universal value among the general names", []asn1.RawValue{
			pair, {Tag: asn1.TagInteger, Bytes: []byte{1}}}, true},
		{"an undefined tag among the general names", []asn1.RawValue{
			pair, {Class: asn1.ClassContextSpecific, Tag: 9, Bytes: []byte(extra)}}, true},
		{"a third field in the model", []asn1.RawValue{nameOfAttributes(t,
			attribute(certstore.OIDTCGAttributeTPMModel, ekModel, extra), firmware)}, true},
		{"a third field in the firmware version", []asn1.RawValue{nameOfAttributes(t,
			model, attribute(certstore.OIDTCGAttributeTPMVersion, ekFirmware, extra))}, true},
		{"a third field in an unrelated attribute", []asn1.RawValue{nameOfAttributes(t,
			attribute(commonName, "Example TPM", extra), model, firmware)}, true},
		{"a third field in an attribute of another name", []asn1.RawValue{
			pair, nameOfAttributes(t, attribute(commonName, "Example TPM", extra))}, true},
		{"a terminated BMPString as the model", []asn1.RawValue{nameOfAttributes(t,
			attribute(certstore.OIDTCGAttributeTPMModel, bmp(ekModel+"\x00")), firmware)}, true},
		{"a terminated BMPString as the firmware version", []asn1.RawValue{nameOfAttributes(t,
			model, attribute(certstore.OIDTCGAttributeTPMVersion, bmp(ekFirmware+"\x00")))}, true},
		{"an attribute without a value", []asn1.RawValue{nameOfAttributes(t,
			attribute(commonName), model, firmware)}, true},
		{"an attribute that is a set", []asn1.RawValue{nameOfAttributes(t,
			constructed(t, asn1.TagSet, commonName, "Example TPM"), model, firmware)}, true},
		{"an attribute whose type is a string", []asn1.RawValue{nameOfAttributes(t,
			attribute(extra, "Example TPM"), model, firmware)}, true},
		{"an attribute whose value does not decode", []asn1.RawValue{nameOfAttributes(t,
			attribute(commonName, asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte{0xff}}),
			model, firmware)}, true},
		{"a relative name with two attributes", []asn1.RawValue{nameOfSets(t,
			constructed(t, asn1.TagSet, model, firmware))}, false},
		{"an empty relative name beside the pair", []asn1.RawValue{nameOfSets(t,
			constructed(t, asn1.TagSet), constructed(t, asn1.TagSet, model),
			constructed(t, asn1.TagSet, firmware))}, true},
		{"an empty relative name in another name", []asn1.RawValue{
			pair, nameOfSets(t, constructed(t, asn1.TagSet))}, true},
	}
	want := Tie{Class: claims.ClassMeasured, Model: ekModel, FirmwareVersion: ekFirmware}
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ek := &x509.Certificate{Extensions: []pkix.Extension{sanExtension(t, tt.names...)}}
			tie, err := MeasuredTie(ek, claims.RootHardwareRooted, rec)
			if tt.refused {
				wantNoTie(t, tie, err, ErrNoTie)
				return
			}
			if err != nil {
				t.Fatalf("MeasuredTie() = %v", err)
			}
			if tie != want {
				t.Fatalf("MeasuredTie() = %+v, want %+v", tie, want)
			}
		})
	}
}

// The kinds are those of GeneralName in RFC 5280, appendix A.2, whose tags are
// implicit but for that of directoryName. Each certificate also holds a
// directoryName with the tested pair, so only the check of the form can refuse
// it.
func TestMeasuredTie_RefusesGeneralNameOfTheWrongForm(t *testing.T) {
	encoded := func(fields ...any) []byte { return constructed(t, asn1.TagSequence, fields...).Bytes }
	oid := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473}
	// party is the partyName of an ediPartyName: a [1] around a UTF8String.
	party := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true,
		Bytes: encoded(asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte("party")})}
	// value is the [0] around the value of an otherName.
	value := asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: encoded("other")}
	pair := directoryName(t, nil, modelAttr(ekModel), firmwareAttr(ekFirmware))
	tests := []struct {
		name        string
		tag         int
		constructed bool
		bytes       []byte
	}{
		{"otherName", 0, true, encoded(oid, value)},
		{"rfc822Name", 1, false, []byte("tpm@example.com")},
		{"dNSName", 2, false, []byte("tpm.example.com")},
		{"x400Address", 3, true, encoded(constructed(t, asn1.TagSequence))},
		{"directoryName", tagDirectoryName, true,
			directoryName(t, nil, tcgAttr(asn1.ObjectIdentifier{2, 5, 4, 3}, "Example TPM")).Bytes},
		{"ediPartyName", 5, true, encoded(party)},
		{"uniformResourceIdentifier", 6, false, []byte("https://example.com/tpm")},
		{"iPAddress", 7, false, []byte{192, 0, 2, 1}},
		{"registeredID", 8, false, []byte{0x2a, 0x03}},
	}
	want := Tie{Class: claims.ClassMeasured, Model: ekModel, FirmwareVersion: ekFirmware}
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, tt := range tests {
		other := asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: tt.tag, IsCompound: tt.constructed, Bytes: tt.bytes,
		}
		t.Run(tt.name+" in its own form", func(t *testing.T) {
			ek := &x509.Certificate{Extensions: []pkix.Extension{sanExtension(t, pair, other)}}
			tie, err := MeasuredTie(ek, claims.RootHardwareRooted, rec)
			if err != nil {
				t.Fatalf("MeasuredTie() = %v", err)
			}
			if tie != want {
				t.Fatalf("MeasuredTie() = %+v, want %+v", tie, want)
			}
		})
		t.Run(tt.name+" in the other form", func(t *testing.T) {
			other.IsCompound = !tt.constructed
			ek := &x509.Certificate{Extensions: []pkix.Extension{sanExtension(t, pair, other)}}
			tie, err := MeasuredTie(ek, claims.RootHardwareRooted, rec)
			wantNoTie(t, tie, err, ErrNoTie)
		})
	}
}

func TestMeasuredTie_AcceptsPairBesideOtherNames(t *testing.T) {
	pair := directoryName(t, nil, modelAttr(ekModel), firmwareAttr(ekFirmware))
	tests := []struct {
		name  string
		other asn1.RawValue
	}{
		{"a dNSName", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("tpm.example.com")}},
		{"a directoryName without either attribute",
			directoryName(t, nil, tcgAttr(asn1.ObjectIdentifier{2, 5, 4, 3}, "Example TPM"))},
	}
	want := Tie{Class: claims.ClassMeasured, Model: ekModel, FirmwareVersion: ekFirmware}
	rec := testedRecord(TestedVersion{Model: ekModel, FirmwareVersion: ekFirmware})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tie, err := MeasuredTie(ekCertificateNaming(t, tt.other, pair), claims.RootHardwareRooted, rec)
			if err != nil {
				t.Fatalf("MeasuredTie() = %v", err)
			}
			if tie != want {
				t.Fatalf("MeasuredTie() = %+v, want %+v", tie, want)
			}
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
