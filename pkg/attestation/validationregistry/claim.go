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
	"fmt"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// Tie states how a key's module is tied to the certificate a claim cites.
// A tie of claims.ClassMeasured carries the model and firmware version that
// one name of the module's endorsement-key certificate states; a tie of
// claims.ClassEndorsed carries the name of the provider that vouches for it.
// No other class is a tie.
type Tie struct {
	Class           claims.Class `json:"class"`
	Model           string       `json:"model,omitempty"`
	FirmwareVersion string       `json:"firmware_version,omitempty"`
	Provider        string       `json:"provider,omitempty"`
}

// validate refuses, with ErrNoTie, a tie without a class that is one, without
// the source its class needs, or with the source of the other class: a claim
// must not read as both measured and endorsed.
func (t Tie) validate() error {
	switch t.Class {
	case claims.ClassMeasured:
		if blank(t.Model) || blank(t.FirmwareVersion) {
			return fmt.Errorf("%w: a measured tie needs a model and a firmware version", ErrNoTie)
		}
		if t.Provider != "" {
			return fmt.Errorf("%w: a measured tie names the provider %q", ErrNoTie, t.Provider)
		}
	case claims.ClassEndorsed:
		if blank(t.Provider) {
			return fmt.Errorf("%w: an endorsed tie needs a provider", ErrNoTie)
		}
		if t.Model != "" || t.FirmwareVersion != "" {
			return fmt.Errorf("%w: an endorsed tie names the model %q and firmware version %q",
				ErrNoTie, t.Model, t.FirmwareVersion)
		}
	default:
		return fmt.Errorf("%w: class %q", ErrNoTie, t.Class)
	}
	return nil
}

// Claim is a module validation claim: the record it cites and the tie of the
// key's module to that record's certificate.
type Claim struct {
	Ref
	Tie Tie `json:"tie"`
}

// Records looks up the records a claim may cite.
type Records interface {
	// Lookup returns the record of ref, or an error that wraps
	// ErrRecordNotFound when there is none.
	Lookup(ctx context.Context, ref Ref) (Record, error)
}

// Check returns the record a claim cites. It refuses a claim without a
// certificate number (ErrNoCertificateNumber) or a tie (ErrNoTie), one whose
// record is absent (ErrRecordNotFound) or not active today
// (ErrRecordNotActive), and one whose record is incomplete. An error of the
// lookup refuses the claim too.
//
// Check compares a measured tie with the tested versions of the record it
// looked up, and refuses one they no longer list (ErrNotTested): the record may
// have changed since MeasuredTie made the tie. An endorsed tie is not compared.
//
// The record is a copy: the caller may change it, its tested versions
// included, without changing what records holds.
func Check(ctx context.Context, records Records, claim Claim) (Record, error) {
	if blank(claim.CertificateNumber) {
		return Record{}, ErrNoCertificateNumber
	}
	if err := claim.Tie.validate(); err != nil {
		return Record{}, err
	}
	if records == nil {
		return Record{}, fmt.Errorf("%w: no registry to look up %s certificate %q in",
			ErrRecordNotFound, claim.Scheme, claim.CertificateNumber)
	}
	rec, err := records.Lookup(ctx, claim.Ref)
	if err != nil {
		return Record{}, fmt.Errorf("validationregistry: look up %s certificate %q: %w",
			claim.Scheme, claim.CertificateNumber, err)
	}
	if rec.Ref != claim.Ref {
		return Record{}, fmt.Errorf("%w: lookup of %s certificate %q returned the record of %s certificate %q",
			ErrRecordNotFound, claim.Scheme, claim.CertificateNumber, rec.Scheme, rec.CertificateNumber)
	}
	if err := rec.activeAt(time.Now()); err != nil {
		return Record{}, err
	}
	if err := rec.Validate(); err != nil {
		return Record{}, err
	}
	if err := claim.Tie.testedBy(rec); err != nil {
		return Record{}, err
	}
	rec.TestedVersions = slices.Clone(rec.TestedVersions)
	return rec, nil
}
