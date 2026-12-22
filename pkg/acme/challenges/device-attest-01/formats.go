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
	"fmt"
	"sync"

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
			Verifier: FormatVerifier(verifyTPMAttestation),
		},
		{
			Name:  format.Name(FormatDICE),
			Class: "dice",
			Claims: map[string]claims.Class{
				"key_origin":      claims.ClassVerified,
				"root_class":      claims.ClassVerified,
				"firmware_stages": claims.ClassMeasured,
			},
			Verifier: FormatVerifier(verifyDICEAttestation),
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
