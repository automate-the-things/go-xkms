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
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Evidence is the Body of the format.Evidence a device-attest-01 format's
// verifier receives: the attestation object, the server's verifier, and the
// key authorization the evidence must cover.
type Evidence struct {
	Object           *AttestationObject
	Verifier         AttestationVerifier
	KeyAuthorization string
}

// CSRBinder is implemented by the format.Verifier of a format whose key
// binding completes against the certificate request, at finalization.
// BindCSRKeyIn binds a format by its registry entry's verifier, so a
// registered format brings its own binding rule; a verifier that does not
// implement it has no binding this carrier can express.
//
// It is the key binding alone. The device identity comes only from the
// identity rule given to CSRBindingFormatVerifier: a verifier that implements
// CSRBinder itself, or wraps one that does, names no device, so
// VerifiedAttestation.DeviceIdentity refuses its evidence.
type CSRBinder interface {
	// CSREvidence returns the evidence pkg/attestation's binding gate judges
	// for the verified attestation and the certificate request whose key must
	// be the attested key.
	CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error)
}

// bindingVerifier is a format.Verifier that is also a CSRBinder and holds the
// format's device identity rule.
type bindingVerifier struct {
	format.Verifier
	identity func(*VerifiedAttestation) (string, error)
	bind     func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error)
}

// CSREvidence implements CSRBinder. A format registered without a binding
// rule binds no key.
func (b bindingVerifier) CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
	if b.bind == nil {
		return nil, &errs.Detail{Err: ErrKeyBindingUnavailable, Detail: string(v.Format) + " has no defined key binding rule"}
	}
	return b.bind(v, csr)
}

// CSRBindingFormatVerifier is FormatVerifier for a format whose key binding
// completes against the certificate request: the verifier it returns is also
// a CSRBinder, whose evidence bind builds.
//
// identity reads the device identity from evidence verify accepted: the value
// the order's permanent-identifier must equal. A format without one names no
// device, so VerifiedAttestation.DeviceIdentity refuses its evidence. A format
// without bind still completes its key binding at finalization, where every
// certificate request is refused with ErrKeyBindingUnavailable.
func CSRBindingFormatVerifier(
	verify evidenceVerifier,
	identity func(*VerifiedAttestation) (string, error),
	bind func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error),
) format.Verifier {
	return bindingVerifier{Verifier: FormatVerifier(verify), identity: identity, bind: bind}
}

// FormatVerifier adapts a device-attest-01 evidence check to a
// format.Verifier. Its result's Detail is the *VerifiedAttestation the check
// returned, and its claims are the ones the check established.
//
// The evidence is refused before it is checked when its body is not
// device-attest-01 evidence, when it brings no AttestationVerifier, and when
// its nonce is not the key authorization in its body: the check answers for
// the key authorization alone, so another nonce would go unchecked.
func FormatVerifier(verify evidenceVerifier) format.Verifier {
	return format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		in, ok := ev.Body.(*Evidence)
		if !ok || in == nil || in.Object == nil {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q got no device-attest-01 evidence", ev.Format)}
		}
		if in.Verifier == nil {
			return nil, ErrNoAttestationVerifier
		}
		if string(ev.Nonce) != in.KeyAuthorization {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q got a nonce that is not the key authorization of its evidence", ev.Format)}
		}
		verified, established, err := verify(ctx, in.Object, in.Verifier, in.KeyAuthorization)
		if err != nil {
			return nil, err
		}
		if verified == nil {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q verified nothing", ev.Format)}
		}
		return &format.Result{Claims: established, Detail: verified}, nil
	})
}

// csrBinderIn returns the CSRBinder of name's entry in formats. A format the
// registry does not hold, or holds without a verifier, is refused with
// ErrKeyBindingUnavailable and a *format.Error naming it: a record verified
// under a format the server no longer verifies is not bound. A verifier that
// is no CSRBinder has no binding this carrier can express, and is refused
// rather than passed.
func csrBinderIn(formats *format.Registry, name AttestationFormat) (CSRBinder, error) {
	entry, err := formats.Lookup(format.Name(name))
	if err != nil {
		return nil, &errs.Joined{Lead: ErrKeyBindingUnavailable, Detail: "the format is not one this server verifies", Cause: err}
	}
	if entry.Verifier == nil {
		return nil, &errs.Joined{
			Lead:   ErrKeyBindingUnavailable,
			Detail: "the format is not one this server verifies",
			Cause:  &format.Error{Format: entry.Name, Err: format.ErrNoVerifier},
		}
	}
	binder, ok := entry.Verifier.(CSRBinder)
	if !ok {
		return nil, &errs.Detail{
			Err:    ErrKeyBindingUnavailable,
			Detail: string(name) + " does not bind the attested key through the CSR",
		}
	}
	return binder, nil
}

// bindsThroughTheCSRIn reports whether this format's key binding can only be
// completed against the CSR, which is to say later than the challenge: its
// entry in formats has a CSRBinder.
func (v *VerifiedAttestation) bindsThroughTheCSRIn(formats *format.Registry) bool {
	if v == nil {
		return false
	}
	_, err := csrBinderIn(formats, v.Format)
	return err == nil
}

// BindCSRKeyIn is BindCSRKey by the formats registered in formats: the
// format's own entry decides how its key binds (CSRBinder), and a format the
// registry no longer verifies is refused with ErrKeyBindingUnavailable and a
// *format.Error naming it, never bound by a rule the server dropped.
func (v *VerifiedAttestation) BindCSRKeyIn(formats *format.Registry, csr *x509.CertificateRequest) error {
	if v == nil {
		return ErrNoVerifiedAttestation
	}
	if csr == nil {
		return &errs.Detail{Err: ErrKeyBindingUnavailable, Detail: "no certificate request to bind to"}
	}
	binder, err := csrBinderIn(formats, v.Format)
	if err != nil {
		return err
	}
	evidence, err := binder.CSREvidence(v, csr)
	if err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return &errs.Joined{
			Lead:   attestation.ErrKeyNotBound,
			Detail: "the certificate request signature does not verify",
			Cause:  err,
		}
	}

	return attestation.VerifyInvariants(evidence)
}

// The claims the shipped formats declare. A "tpm" or "dice" result carries the
// ones its check established.
const (
	claimAKCertificate  = "ak_certificate_pem"
	claimKeyOrigin      = "key_origin"
	claimRootClass      = "root_class"
	claimFirmwareStages = "firmware_stages"
)

// FormatEntries returns the registry entries of the formats device-attest-01
// verifies: "tpm" (an AIK chain and a TPM2_Certify over the key
// authorization) and "dice" (a provisioning record and a DICE nonce). The
// platform class of "dice" is trustzone
// (docs/attested-key-release/engineering.md section 2).
func FormatEntries() []format.Entry {
	return []format.Entry{
		{
			Name:         format.Name(FormatTPM),
			Class:        "tpm",
			RootPurposes: []string{"ak-root"},
			Claims: map[string]claims.Class{
				claimAKCertificate: claims.ClassEndorsed,
				claimKeyOrigin:     claims.ClassVerified,
			},
			Verifier: CSRBindingFormatVerifier(verifyTPMAttestation, tpmEvidenceIdentity, tpmCSREvidence),
		},
		{
			Name:  format.Name(FormatDICE),
			Class: "trustzone",
			Claims: map[string]claims.Class{
				claimKeyOrigin:      claims.ClassVerified,
				claimRootClass:      claims.ClassVerified,
				claimFirmwareStages: claims.ClassMeasured,
			},
			Verifier: CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, diceCSREvidence),
		},
	}
}

// RegisterFormats registers FormatEntries in reg.
func RegisterFormats(reg *format.Registry) error {
	for _, e := range FormatEntries() {
		if err := reg.Register(e); err != nil {
			return fmt.Errorf("device-attest-01: register format: %w", err)
		}
	}
	return nil
}

// NewFormats returns a registry holding FormatEntries and nothing else.
func NewFormats() (*format.Registry, error) {
	reg := format.NewRegistry()
	if err := RegisterFormats(reg); err != nil {
		return nil, err
	}
	return reg, nil
}

// defaultFormats is the registry VerifyAttestation, ValidateAttestationFormat
// and DeviceIdentityFromCertificate use when no registry is given: FormatEntries.
var defaultFormats = sync.OnceValues(NewFormats)
