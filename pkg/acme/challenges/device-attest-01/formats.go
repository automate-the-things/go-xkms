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

package deviceattest01

import (
	"context"
	"crypto/x509"
	"fmt"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The platform classes and trust-root purposes of this package's formats.
// The root purposes are the stored endorsement kinds that anchor them.
const (
	classTPM = "tpm"
	// classDICE is trustzone (docs/attested-key-release/engineering.md §2):
	// a dice device enrols and is appraised, and it is not a release target.
	classDICE = "trustzone"

	rootPurposeAKRoot = "ak-root"
	rootPurposeEKRoot = "ek-root"
)

// FormatSource is an AttestationVerifier that carries the server's format
// registry. VerifyAttestation dispatches through it; a verifier without one
// gets this package's formats (Formats).
type FormatSource interface {
	Formats() *format.Registry
}

// Formats returns the registry entries of the formats this package verifies,
// tpm and dice. Each entry's verifier takes the attestation request as the
// evidence payload, the key authorization as the nonce, and an
// AttestationVerifier as its anchors.
func Formats() []format.Entry {
	return []format.Entry{
		{
			Name:         format.Name(FormatTPM),
			Class:        classTPM,
			RootPurposes: []string{rootPurposeAKRoot, rootPurposeEKRoot},
			Verifier:     entryVerifier(FormatTPM, verifyTPMAttestation, tpmCSREvidence),
		},
		{
			Name:     format.Name(FormatDICE),
			Class:    classDICE,
			Verifier: entryVerifier(FormatDICE, verifyDICEAttestation, diceCSREvidence),
		},
	}
}

// verifiesFormat reports whether formats has an entry with a verifier for
// name.
func verifiesFormat(formats *format.Registry, name AttestationFormat) bool {
	entry, err := formats.Lookup(format.Name(name))
	return err == nil && entry.Verifier != nil
}

// FormatsOf returns the verifier's registry (FormatSource), or one holding
// Formats: the registry a challenge verifies under, and so the one its
// record binds under at finalization (BindCSRKeyIn).
func FormatsOf(verifier AttestationVerifier) *format.Registry {
	if src, ok := verifier.(FormatSource); ok {
		if reg := src.Formats(); reg != nil {
			return reg
		}
	}
	reg, err := format.NewRegistry(Formats()...)
	if err != nil {
		// Formats names each format once under one class.
		panic(fmt.Sprintf("device-attest-01: %v", err))
	}
	return reg
}

// verifyRegistered checks the attestation object with its format's entry in
// formats. A format without an entry, or whose entry does not verify
// device-attest-01 evidence, is refused by its name.
func verifyRegistered(ctx context.Context, formats *format.Registry, obj *AttestationObject, payload []byte, verifier AttestationVerifier, expectedKeyAuth string) (*VerifiedAttestation, error) {
	entry, err := formats.Lookup(format.Name(obj.Format))
	if err != nil {
		return nil, &errs.Joined{Lead: ErrInvalidAttestationFormat, Cause: err}
	}
	if entry.Verifier == nil {
		return nil, &errs.Joined{Lead: ErrInvalidAttestationFormat, Cause: &format.NoVerifierError{Name: format.Name(obj.Format)}}
	}
	result, err := entry.Verifier.Verify(ctx, format.Evidence{Payload: payload, Nonce: []byte(expectedKeyAuth), Anchors: verifier})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, &errs.Detail{Err: ErrInvalidAttestationFormat, Detail: fmt.Sprintf("format %q gives no result", obj.Format)}
	}
	verified, ok := result.Detail.(*VerifiedAttestation)
	if !ok || verified == nil {
		return nil, &errs.Detail{Err: ErrInvalidAttestationFormat, Detail: fmt.Sprintf("format %q gives no device-attest-01 result", obj.Format)}
	}
	// The entry names the device; a result that names none is no
	// authorization of any order's identifier (#3425).
	if result.Device == "" {
		return nil, &errs.Detail{Err: ErrDeviceIdentityUnavailable, Detail: fmt.Sprintf("format %q names no device", obj.Format)}
	}
	verified.Device = result.Device
	return verified, nil
}

// entryVerifier adapts one of this package's evidence checks, and the CSR
// binding of its format, to a registry verifier.
func entryVerifier(name AttestationFormat, check evidenceVerifier, binding csrEvidence) format.Verifier {
	return &packageVerifier{name: name, check: check, bind: bindThroughGate(binding)}
}

// packageVerifier is the registry verifier of one of this package's formats:
// it verifies the challenge's evidence and binds the CSR at finalization.
type packageVerifier struct {
	name  AttestationFormat
	check evidenceVerifier
	bind  func(*VerifiedAttestation, *x509.CertificateRequest) error
}

// BindCSR implements CSRBinder.
func (p *packageVerifier) BindCSR(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
	return p.bind(v, csr)
}

// Verify implements format.Verifier.
func (p *packageVerifier) Verify(ctx context.Context, ev format.Evidence) (*format.Result, error) {
	verifier, ok := ev.Anchors.(AttestationVerifier)
	if !ok || verifier == nil {
		return nil, ErrNoAttestationVerifier
	}
	obj, err := ParseAttestationRequest(ev.Payload)
	if err != nil {
		return nil, caerrors.MalformedError("device-attest-01: %v", err)
	}
	if AttestationFormat(obj.Format) != p.name {
		return nil, &errs.Detail{Err: ErrInvalidAttestationFormat, Detail: fmt.Sprintf("format %q evidence given to the %q verifier", obj.Format, p.name)}
	}
	verified, err := p.check(ctx, obj, verifier, string(ev.Nonce))
	if err != nil {
		return nil, err
	}
	device, err := deviceIdentity(p.name, verified)
	if err != nil {
		return nil, err
	}
	return &format.Result{Format: format.Name(p.name), Device: device, Detail: verified}, nil
}

// deviceIdentity names the hardware identity of verified evidence the way
// ACME does (VerifiedAttestation.DeviceIdentity): for tpm the RFC 4043
// permanentIdentifier of the AIK certificate, for dice the UEID its leaf
// states. Evidence that names no device unambiguously (no
// identifier, a malformed one, or two) is refused with
// ErrDeviceIdentityUnavailable: a result names the device it came from, or
// there is no result (#3425).
func deviceIdentity(name AttestationFormat, verified *VerifiedAttestation) (string, error) {
	return DeviceIdentityFromCertificate(name, verified.Leaf)
}
