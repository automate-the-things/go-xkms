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
	"reflect"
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
// binding completes against the certificate request, at finalization, and is
// judged by pkg/attestation's binding gate. BindCSRKeyIn binds a format by its
// registry entry's verifier, so a registered format brings its own binding
// rule. A format the gate has no rule for compares the key itself, by the bind
// function of CSRBindingFormatVerifier. A verifier with neither has no binding
// this carrier can express.
//
// The rule belongs to the registered verifier and is not inherited. A verifier
// that embeds the format.Verifier CSRBindingFormatVerifier returned has its
// Verify and neither of its rules: it binds by its own CSREvidence, and
// without one every certificate request is refused with
// ErrKeyBindingUnavailable.
//
// It is the key binding alone. The device identity comes only from the
// identity rule given to CSRBindingFormatVerifier: a verifier that implements
// CSRBinder itself, or wraps one that does, names no device, so
// VerifiedAttestation.DeviceIdentity refuses its evidence.
type CSRBinder interface {
	// CSREvidence returns the evidence that binds the certificate request's
	// key to the key v attests. attestation.VerifyInvariants judges it: the
	// request is bound only when it passes, and no evidence binds nothing.
	//
	// The gate compares the evidence with its SubjectSPKI, so that must be the
	// request's SubjectPublicKeyInfo, never the attested key. BindCSRKeyIn has
	// verified the request's own signature before.
	CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error)
}

// csrBindingRule judges a certificate request whose own signature verified: it
// returns nil only when the request's key is the attested key.
type csrBindingRule func(*VerifiedAttestation, *x509.CertificateRequest) error

// bindingVerifier is the format.Verifier CSRBindingFormatVerifier builds. It
// holds the format's device identity rule and its key binding rule, which this
// package reads from the type itself: it is no CSRBinder, whose answer the
// binding gate would judge again.
type bindingVerifier struct {
	format.Verifier
	identity func(*VerifiedAttestation) (string, error)
	bind     csrBindingRule
}

// bindCSRKey answers with the format's binding rule. A format registered
// without one binds no key.
func (b bindingVerifier) bindCSRKey(v *VerifiedAttestation, csr *x509.CertificateRequest) error {
	if b.bind == nil {
		return &errs.Detail{Err: ErrKeyBindingUnavailable, Detail: string(v.Format) + " has no defined key binding rule"}
	}
	return b.bind(v, csr)
}

// bindByCSRBinder is the binding rule of a verifier that implements CSRBinder:
// the evidence it returns must pass pkg/attestation's binding gate.
func bindByCSRBinder(binder CSRBinder) csrBindingRule {
	return bindByInvariants(func(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
		ev, err := binder.CSREvidence(v, csr)
		if err == nil && ev == nil {
			return nil, &errs.Detail{Err: ErrKeyBindingUnavailable, Detail: string(v.Format) + " returned no binding evidence"}
		}
		return ev, err
	})
}

// CSRBindingFormatVerifier is FormatVerifier for a format whose key binding
// completes against the certificate request: BindCSRKeyIn answers with bind
// for the verifier it returns.
//
// bind returns nil only when the certificate request's key is the attested
// key, and nothing checks the key after it. The shipped formats, "tpm" and
// "dice", answer by pkg/attestation's binding gate
// (attestation.VerifyInvariants). Its table has rules for other formats too,
// and it refuses a format the table does not hold: such a format compares the
// key itself in bind.
//
// identity reads the device identity from evidence verify accepted: the value
// the order's permanent-identifier must equal. A format without one names no
// device, so VerifiedAttestation.DeviceIdentity refuses its evidence. A format
// without bind still completes its key binding at finalization, where every
// certificate request is refused with ErrKeyBindingUnavailable. A nil verify is
// refused as FormatVerifier refuses it.
func CSRBindingFormatVerifier(
	verify evidenceVerifier,
	identity func(*VerifiedAttestation) (string, error),
	bind func(*VerifiedAttestation, *x509.CertificateRequest) error,
) format.Verifier {
	if verify == nil {
		return format.VerifierFunc(nil)
	}
	return bindingVerifier{Verifier: FormatVerifier(verify), identity: identity, bind: bind}
}

// holdsNoPolicy reports whether verifier is nil or a nil pointer inside the
// interface, such as a nil *TrustAnchorVerifier: that compares unequal to nil,
// and holds no trust policy either.
func holdsNoPolicy(verifier AttestationVerifier) bool {
	v := reflect.ValueOf(verifier)
	return !v.IsValid() || v.Kind() == reflect.Pointer && v.IsNil()
}

// FormatVerifier adapts a device-attest-01 evidence check to a
// format.Verifier. Its result's Detail is the *VerifiedAttestation the check
// returned, and its claims are the ones the check established.
//
// The evidence is refused before it is checked when its body is not
// device-attest-01 evidence, when it brings no AttestationVerifier, and when
// its nonce is not the key authorization in its body: the check answers for
// the key authorization alone, so another nonce would go unchecked.
//
// A nil verify checks nothing: the verifier returned for it is a nil
// format.VerifierFunc, which format.Registry.Register refuses with
// format.ErrInvalidEntry. A plain nil would not do, since an entry that is no
// release target may be registered without a verifier.
func FormatVerifier(verify evidenceVerifier) format.Verifier {
	if verify == nil {
		return format.VerifierFunc(nil)
	}
	return format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		in, ok := ev.Body.(*Evidence)
		if !ok || in == nil || in.Object == nil {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q got no device-attest-01 evidence", ev.Format)}
		}
		if holdsNoPolicy(in.Verifier) {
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

// csrBinderIn returns the binding rule of name's entry in formats: the one
// CSRBindingFormatVerifier was given, or the verifier's own CSRBinder. A format
// the registry does not hold, or holds without a verifier, is refused with
// ErrKeyBindingUnavailable and a *format.Error naming it: a record verified
// under a format the server no longer verifies is not bound. A verifier with
// neither rule has no binding this carrier can express, and is refused rather
// than passed.
func csrBinderIn(formats *format.Registry, name AttestationFormat) (csrBindingRule, error) {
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
	switch verifier := entry.Verifier.(type) {
	case bindingVerifier:
		return verifier.bindCSRKey, nil
	case CSRBinder:
		return bindByCSRBinder(verifier), nil
	default:
		return nil, &errs.Detail{
			Err:    ErrKeyBindingUnavailable,
			Detail: string(name) + " does not bind the attested key through the CSR",
		}
	}
}

// bindsThroughTheCSRIn reports whether this format's key binding can only be
// completed against the CSR, which is to say later than the challenge: its
// entry in formats has a binding rule (csrBinderIn).
func (v *VerifiedAttestation) bindsThroughTheCSRIn(formats *format.Registry) bool {
	if v == nil {
		return false
	}
	_, err := csrBinderIn(formats, v.Format)
	return err == nil
}

// BindCSRKeyIn is BindCSRKey by the formats registered in formats: the
// format's own entry decides how its key binds, by the rule given to
// CSRBindingFormatVerifier or by its CSRBinder, and a format the registry no
// longer verifies is refused with ErrKeyBindingUnavailable and a *format.Error
// naming it, never bound by a rule the server dropped.
//
// The certificate request's own signature is verified here, for every format
// and before its rule is asked, so no rule can accept a request whose sender
// did not show it holds the private key.
func (v *VerifiedAttestation) BindCSRKeyIn(formats *format.Registry, csr *x509.CertificateRequest) error {
	if v == nil {
		return ErrNoVerifiedAttestation
	}
	if csr == nil {
		return &errs.Detail{Err: ErrKeyBindingUnavailable, Detail: "no certificate request to bind to"}
	}
	bind, err := csrBinderIn(formats, v.Format)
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

	return bind(v, csr)
}

// The claims the shipped formats declare. A "tpm" or "dice" result carries the
// ones its check established.
const (
	claimAKCertificate  = "ak_certificate_pem"
	claimKeyOrigin      = "key_origin"
	claimFirmwareStages = "firmware_stages"
)

// FormatEntries returns the registry entries of the formats device-attest-01
// verifies: "tpm" (an AIK chain and a TPM2_Certify over the key
// authorization) and "dice" (a provisioning record and a DICE nonce). "dice"
// declares no key_origin and no root_class: its evidence identifies the key and
// says neither where it was made nor how the platform is rooted (diceClaims).
// "tpm" is the server's one entry of TPM evidence, so it declares the roots a
// TPM quote is anchored in: the attestation key's, and the endorsement key's
// that classes the platform root.
// The platform class of "dice" is trustzone
// (docs/attested-key-release/engineering.md section 2).
func FormatEntries() []format.Entry {
	return []format.Entry{
		{
			Name:         format.Name(FormatTPM),
			Class:        "tpm",
			RootPurposes: []string{"ak-root", "ek-root"},
			Claims: map[string]claims.Class{
				claimAKCertificate: claims.ClassEndorsed,
				claimKeyOrigin:     claims.ClassVerified,
			},
			Verifier: CSRBindingFormatVerifier(verifyTPMAttestation, tpmEvidenceIdentity, bindByInvariants(tpmCSREvidence)),
		},
		{
			Name:  format.Name(FormatDICE),
			Class: "trustzone",
			Claims: map[string]claims.Class{
				claimFirmwareStages: claims.ClassEndorsed,
			},
			Verifier: CSRBindingFormatVerifier(verifyDICEAttestation, diceEvidenceIdentity, bindByInvariants(diceCSREvidence)),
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
