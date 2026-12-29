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
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// tagDirectoryName is the context-specific tag of a directoryName among the
// general names of a subject alternative name (RFC 5280, section 4.2.1.6).
const tagDirectoryName = 4

// tagLastGeneralName is the highest context-specific tag of a general name, that
// of a registeredID (RFC 5280, section 4.2.1.6).
const tagLastGeneralName = 8

// attributeSET is a relative name whose attributes are not decoded yet. The
// asn1 package reads a slice type as a SET when its name ends in "SET".
type attributeSET []asn1.RawValue

// MeasuredTie ties a TPM to rec by the model and firmware version that its
// endorsement-key certificate ek states in one directoryName of its subject
// alternative name. Both must equal those of one tested version of rec,
// character for character.
//
// The caller has verified ek, and root is the class its chain showed. Only
// claims.RootHardwareRooted makes a tie; any other class is refused with
// ErrEKNotHardwareRooted. A certificate is refused with ErrNoTie unless exactly
// one directoryName carries the model or the firmware version, and carries each
// of them once. A malformed subject alternative name is refused the same way,
// also where the fault is not in the model or the firmware version: a general
// name that is constructed where its kind is primitive or the reverse, a relative
// distinguished name without an attribute, or an attribute with a field after its
// value. A version rec does not list is refused with ErrNotTested.
//
// MeasuredTie does not judge whether rec is active: Check does, and it compares
// the tie again with the record the registry then holds.
func MeasuredTie(ek *x509.Certificate, root claims.RootClass, rec Record) (Tie, error) {
	if root != claims.RootHardwareRooted {
		return Tie{}, fmt.Errorf("%w: its root class is %q", ErrEKNotHardwareRooted, root)
	}
	version, err := certificateVersion(ek)
	if err != nil {
		return Tie{}, fmt.Errorf("endorsement-key certificate: %w", err)
	}
	tie := Tie{Class: claims.ClassMeasured, Model: version.Model, FirmwareVersion: version.FirmwareVersion}
	if err := tie.validate(); err != nil {
		return Tie{}, fmt.Errorf("endorsement-key certificate: %w", err)
	}
	if err := tie.testedBy(rec); err != nil {
		return Tie{}, err
	}
	return tie, nil
}

// testedBy refuses, with ErrNotTested, a measured tie whose model and firmware
// version are not together one tested version of rec. An endorsed tie names no
// version, so there is nothing to compare.
func (t Tie) testedBy(rec Record) error {
	if t.Class != claims.ClassMeasured {
		return nil
	}
	version := TestedVersion{Model: t.Model, FirmwareVersion: t.FirmwareVersion}
	if !slices.Contains(rec.TestedVersions, version) {
		return fmt.Errorf("%w: %s certificate %q does not list model %q with firmware version %q",
			ErrNotTested, rec.Scheme, rec.CertificateNumber, t.Model, t.FirmwareVersion)
	}
	return nil
}

// certificateVersion reads the model and firmware version of a TPM from the
// one directoryName of ek's subject alternative name that states them. It does
// not use certstore.ParseTCGAttributes, which merges the attributes of every
// name and so can yield a pair that no name states. It refuses, with ErrNoTie,
// a second name that carries either attribute, and a subject alternative name
// that is malformed: one with an element that is no general name, with a general
// name that is constructed where its kind is primitive or the reverse, or with a
// directoryName that decodeName refuses. The content of the other kinds of
// general name is not read.
func certificateVersion(ek *x509.Certificate) (TestedVersion, error) {
	if ek == nil {
		return TestedVersion{}, fmt.Errorf("%w: no certificate", ErrNoTie)
	}
	var found []TestedVersion
	for _, ext := range ek.Extensions {
		if !ext.Id.Equal(certstore.OIDSubjectAltName) {
			continue
		}
		var names []asn1.RawValue
		if err := unmarshalAll(ext.Value, &names); err != nil {
			return TestedVersion{}, fmt.Errorf("%w: subject alternative name: %w", ErrNoTie, err)
		}
		for _, name := range names {
			if name.Class != asn1.ClassContextSpecific || name.Tag > tagLastGeneralName {
				return TestedVersion{}, fmt.Errorf("%w: class %d tag %d is no general name",
					ErrNoTie, name.Class, name.Tag)
			}
			if name.IsCompound != constructedGeneralName(name.Tag) {
				return TestedVersion{}, fmt.Errorf("%w: general name with tag %d: constructed is %t, want %t",
					ErrNoTie, name.Tag, name.IsCompound, !name.IsCompound)
			}
			if name.Tag != tagDirectoryName {
				continue
			}
			// The tag is explicit, so it holds the encoding of the name.
			rdns, err := decodeName(name.Bytes)
			if err != nil {
				return TestedVersion{}, fmt.Errorf("%w: directoryName: %w", ErrNoTie, err)
			}
			version, stated, err := nameVersion(rdns)
			if err != nil {
				return TestedVersion{}, err
			}
			if stated {
				found = append(found, version)
			}
		}
	}
	if len(found) != 1 {
		return TestedVersion{}, fmt.Errorf("%w: %d directoryNames state a model and firmware version, want one",
			ErrNoTie, len(found))
	}
	return found[0], nil
}

// constructedGeneralName reports whether DER encodes the general name with the
// context-specific tag as a constructed value. The tags are implicit (RFC 5280,
// appendix A.2), so a name has the form of its type: otherName (0), x400Address
// (3) and ediPartyName (5) are sequences, and the others are strings or an
// object identifier. The tag of directoryName is explicit, because its type is a
// choice, and so is constructed as well.
func constructedGeneralName(tag int) bool {
	switch tag {
	case 0, 3, tagDirectoryName, 5:
		return true
	default:
		return false
	}
}

// decodeName decodes the name der holds and refuses any byte that is not part
// of it. Decoding into a pkix.RDNSequence would not: the asn1 package passes
// over the fields of a sequence that the struct it fills does not have. It also
// refuses a relative distinguished name that holds no attribute: RFC 5280,
// appendix A.1, defines it as a set of at least one.
func decodeName(der []byte) (pkix.RDNSequence, error) {
	var sets []attributeSET
	if err := unmarshalAll(der, &sets); err != nil {
		return nil, err
	}
	name := make(pkix.RDNSequence, 0, len(sets))
	for _, set := range sets {
		if len(set) == 0 {
			return nil, errors.New("a relative distinguished name without an attribute")
		}
		rdn := make(pkix.RelativeDistinguishedNameSET, 0, len(set))
		for _, raw := range set {
			attr, err := decodeAttribute(raw.FullBytes)
			if err != nil {
				return nil, fmt.Errorf("attribute: %w", err)
			}
			rdn = append(rdn, attr)
		}
		name = append(name, rdn)
	}
	return name, nil
}

// decodeAttribute decodes an attribute that is a sequence of its type and its
// value and nothing else. It refuses a BMPString that ends in a null character,
// which the asn1 package drops from the string it returns.
func decodeAttribute(der []byte) (attr pkix.AttributeTypeAndValue, err error) {
	var fields []asn1.RawValue
	if err := unmarshalAll(der, &fields); err != nil {
		return attr, err
	}
	if len(fields) != 2 {
		return attr, fmt.Errorf("%d fields, want a type and a value", len(fields))
	}
	if err := unmarshalAll(fields[0].FullBytes, &attr.Type); err != nil {
		return attr, fmt.Errorf("type: %w", err)
	}
	value := fields[1]
	if err := unmarshalAll(value.FullBytes, &attr.Value); err != nil {
		return attr, fmt.Errorf("value: %w", err)
	}
	if value.Class == asn1.ClassUniversal && value.Tag == asn1.TagBMPString &&
		bytes.HasSuffix(value.Bytes, []byte{0, 0}) {
		return attr, errors.New("value: a BMPString that ends in a null character")
	}
	return attr, nil
}

// nameVersion reads the model and firmware version one name states. A name
// that carries neither attribute states none; one that carries only one of
// them, or either more than once, is refused with ErrNoTie. An attribute that
// is not a string reads as blank.
func nameVersion(name pkix.RDNSequence) (version TestedVersion, stated bool, err error) {
	var models, firmwares int
	for _, rdn := range name {
		for _, attr := range rdn {
			value, _ := attr.Value.(string)
			switch {
			case attr.Type.Equal(certstore.OIDTCGAttributeTPMModel):
				models++
				version.Model = value
			case attr.Type.Equal(certstore.OIDTCGAttributeTPMVersion):
				firmwares++
				version.FirmwareVersion = value
			}
		}
	}
	if models == 0 && firmwares == 0 {
		return TestedVersion{}, false, nil
	}
	if models != 1 || firmwares != 1 {
		return TestedVersion{}, false, fmt.Errorf(
			"%w: a directoryName carries %d models and %d firmware versions, want one of each",
			ErrNoTie, models, firmwares)
	}
	return version, true, nil
}

// unmarshalAll decodes der into val and refuses bytes after the value.
func unmarshalAll(der []byte, val any) error {
	rest, err := asn1.Unmarshal(der, val)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("%d trailing bytes", len(rest))
	}
	return nil
}

// EndorsedTie ties a key's module to a certificate by the word of provider.
// It refuses a blank provider with ErrNoTie.
func EndorsedTie(provider string) (Tie, error) {
	tie := Tie{Class: claims.ClassEndorsed, Provider: provider}
	if err := tie.validate(); err != nil {
		return Tie{}, err
	}
	return tie, nil
}
