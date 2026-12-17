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
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The platform classes and trust-root purposes of this package's formats.
// The root purposes are the stored endorsement kinds that anchor them.
const (
	classTPM = "tpm"
	// classDICE is trustzone: a DICE device enrols and is appraised but is
	// never a key release target (docs/attested-key-release/engineering.md).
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
			Verifier:     entryVerifier(FormatTPM, verifyTPMAttestation),
		},
		{
			Name:     format.Name(FormatDICE),
			Class:    classDICE,
			Verifier: entryVerifier(FormatDICE, verifyDICEAttestation),
		},
	}
}

// entriesByFormat indexes entries by their format.
func entriesByFormat(entries []format.Entry) map[AttestationFormat]format.Entry {
	byFormat := make(map[AttestationFormat]format.Entry, len(entries))
	for _, e := range entries {
		byFormat[AttestationFormat(e.Name)] = e
	}
	return byFormat
}

// formatsOf returns the verifier's registry, or one holding Formats.
func formatsOf(verifier AttestationVerifier) *format.Registry {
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
		return nil, &errs.Detail{Err: ErrInvalidAttestationFormat, Detail: fmt.Sprintf("format %q has no verifier", obj.Format)}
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
	return verified, nil
}

// entryVerifier adapts one of this package's evidence checks to a registry
// verifier.
func entryVerifier(name AttestationFormat, check evidenceVerifier) format.Verifier {
	return format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		verifier, ok := ev.Anchors.(AttestationVerifier)
		if !ok || verifier == nil {
			return nil, ErrNoAttestationVerifier
		}
		obj, err := ParseAttestationRequest(ev.Payload)
		if err != nil {
			return nil, caerrors.MalformedError("device-attest-01: %v", err)
		}
		if AttestationFormat(obj.Format) != name {
			return nil, &errs.Detail{Err: ErrInvalidAttestationFormat, Detail: fmt.Sprintf("format %q evidence given to the %q verifier", obj.Format, name)}
		}
		verified, err := check(ctx, obj, verifier, string(ev.Nonce))
		if err != nil {
			return nil, err
		}
		if verified == nil {
			return nil, ErrNoVerifiedAttestation
		}
		verified.Format = name
		device, err := deviceIdentity(verified)
		if err != nil {
			return nil, err
		}
		return &format.Result{Format: format.Name(name), Device: device, Detail: verified}, nil
	})
}

// deviceIdentity names the hardware identity of verified evidence: the
// SHA-256 of its leaf certificate, else of the attested key's public area.
// deviceIdentity names the hardware identity of verified evidence, the same
// for every challenge the device answers: the identity its leaf states (a
// dice leaf's UEID, a tpm leaf's permanent identifier). A dice leaf without
// one is refused, since its certificate changes with each challenge; a tpm
// AK certificate naming none is identified by the SHA-256 of the certificate,
// else of the attested key's public area, both fixed for the device.
func deviceIdentity(verified *VerifiedAttestation) (string, error) {
	if verified.Leaf != nil {
		id, err := verified.DeviceIdentity()
		switch {
		case err == nil && id != "":
			return id, nil
		case verified.Format == FormatDICE:
			if err == nil {
				err = ErrDeviceIdentityUnavailable
			}
			return "", err
		}
		sum := sha256.Sum256(verified.Leaf.Raw)
		return hex.EncodeToString(sum[:]), nil
	}
	if len(verified.PubArea) > 0 {
		sum := sha256.Sum256(verified.PubArea)
		return hex.EncodeToString(sum[:]), nil
	}
	return "", ErrDeviceIdentityUnavailable
}
