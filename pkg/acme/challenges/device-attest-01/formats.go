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
type CSRBinder interface {
	// CSREvidence returns the evidence pkg/attestation's binding gate judges
	// for the verified attestation and the certificate request whose key must
	// be the attested key.
	CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error)
}

// bindingVerifier is a format.Verifier that is also a CSRBinder.
type bindingVerifier struct {
	format.Verifier
	bind func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error)
}

// CSREvidence implements CSRBinder.
func (b bindingVerifier) CSREvidence(v *VerifiedAttestation, csr *x509.CertificateRequest) (*attestation.Evidence, error) {
	return b.bind(v, csr)
}

// CSRBindingFormatVerifier is FormatVerifier for a format whose key binding
// completes against the certificate request: the verifier it returns is also
// a CSRBinder, whose evidence bind builds.
func CSRBindingFormatVerifier(verify evidenceVerifier, bind func(*VerifiedAttestation, *x509.CertificateRequest) (*attestation.Evidence, error)) format.Verifier {
	return bindingVerifier{Verifier: FormatVerifier(verify), bind: bind}
}

// identitySource is implemented by the format.Verifier of a format that knows
// where its evidence names the device. VerifiedAttestation.DeviceIdentity asks
// the verifier the evidence was judged by, so a registered format, of any
// package, brings its own identity rule by having this method.
type identitySource interface {
	// DeviceIdentity returns the identity of the device v's verified evidence
	// names, or an error when it names none. It is never empty without one.
	DeviceIdentity(v *VerifiedAttestation) (string, error)
}

// leafIdentityVerifier is the verifier of a format whose attestation leaf
// certificate names the device.
type leafIdentityVerifier struct {
	bindingVerifier
	read func(leaf *x509.Certificate) (string, error)
}

// DeviceIdentity implements identitySource.
func (l leafIdentityVerifier) DeviceIdentity(v *VerifiedAttestation) (string, error) {
	leaf, err := v.verifiedLeaf()
	if err != nil {
		return "", err
	}
	return l.read(leaf)
}

// FormatVerifier adapts a device-attest-01 evidence check to a
// format.Verifier. Its result's Detail is the *VerifiedAttestation the check
// returned.
func FormatVerifier(verify evidenceVerifier) format.Verifier {
	return format.VerifierFunc(func(ctx context.Context, ev format.Evidence) (*format.Result, error) {
		in, ok := ev.Body.(*Evidence)
		if !ok || in == nil || in.Object == nil {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q got no device-attest-01 evidence", ev.Format)}
		}
		verified, err := verify(ctx, in.Object, in.Verifier, in.KeyAuthorization)
		if err != nil {
			return nil, err
		}
		if verified == nil {
			return nil, &errs.Detail{Err: ErrInvalidAttestationObject, Detail: fmt.Sprintf("format %q verified nothing", ev.Format)}
		}
		return &format.Result{Detail: verified}, nil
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

// FormatEntries returns the registry entries of the formats device-attest-01
// verifies: "tpm" (an AIK chain and a TPM2_Certify over the key
// authorization) and "dice" (a provisioning record and a DICE nonce).
func FormatEntries() []format.Entry {
	return []format.Entry{
		{
			Name:         format.Name(FormatTPM),
			Class:        "tpm",
			RootPurposes: []string{"ak-root"},
			Claims: map[string]claims.Class{
				"ak_certificate_pem": claims.ClassEndorsed,
				"key_origin":         claims.ClassVerified,
			},
			Verifier: leafIdentityVerifier{
				bindingVerifier: bindingVerifier{Verifier: FormatVerifier(verifyTPMAttestation), bind: tpmCSREvidence},
				read:            permanentIdentifierFromCertificate,
			},
		},
		{
			Name:  format.Name(FormatDICE),
			Class: "dice",
			Claims: map[string]claims.Class{
				"key_origin":      claims.ClassVerified,
				"root_class":      claims.ClassVerified,
				"firmware_stages": claims.ClassMeasured,
			},
			Verifier: leafIdentityVerifier{
				bindingVerifier: bindingVerifier{Verifier: FormatVerifier(verifyDICEAttestation), bind: diceCSREvidence},
				read:            diceDeviceIdentity,
			},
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

// defaultFormats is the registry VerifyAttestation and
// ValidateAttestationFormat use when no registry is given: FormatEntries.
var defaultFormats = sync.OnceValues(NewFormats)
