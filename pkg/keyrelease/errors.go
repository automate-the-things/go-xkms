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

package keyrelease

import (
	"errors"
	"fmt"
)

var (
	// ErrNilRegistry is returned by NewReleaser without a format registry.
	ErrNilRegistry = errors.New("keyrelease: nil evidence format registry")

	// ErrNilAuditSink is returned by NewReleaser without an audit sink.
	ErrNilAuditSink = errors.New("keyrelease: nil audit sink")

	// ErrInvalidRegistration is returned for a blank format or class.
	ErrInvalidRegistration = errors.New("keyrelease: evidence format and platform class must be named")

	// ErrFormatConflict is returned when a format is registered under a
	// second class.
	ErrFormatConflict = errors.New("keyrelease: evidence format already registered")

	// ErrNilRecord is returned for a request without a key policy record.
	ErrNilRecord = errors.New("keyrelease: nil key policy record")

	// ErrNilAppraisal is returned for a request without an appraisal.
	ErrNilAppraisal = errors.New("keyrelease: nil appraisal")

	// ErrNoMaterial is returned for a request without key material.
	ErrNoMaterial = errors.New("keyrelease: no key material")

	// ErrReleaseClassRefused is what a refusal unwraps to when the result's
	// platform class, root class or vTPM boundary does not meet the
	// condition.
	ErrReleaseClassRefused = errors.New("keyrelease: release class refused")
)

// Reason says why a release was refused.
type Reason string

// Refusal reasons.
const (
	ReasonKeyUnavailable   Reason = "key-unavailable"
	ReasonNoCondition      Reason = "no-release-condition"
	ReasonInvalidCondition Reason = "invalid-release-condition"
	ReasonNotVerified      Reason = "evidence-not-verified"
	ReasonUnknownFormat    Reason = "unknown-evidence-format"
	ReasonPlatformClass    Reason = "platform-class-not-allowed"

	ReasonRootClassMissing      Reason = "root-class-missing"
	ReasonRootClassBelowMinimum Reason = "root-class-below-minimum"
	ReasonVTPMBoundary          Reason = "vtpm-boundary-not-allowed"

	ReasonReferenceValues Reason = "reference-values-not-allowed"
	ReasonMeasurement     Reason = "launch-measurement-mismatch"
	ReasonPolicyException Reason = "policy-exception-in-log"
	ReasonEvidenceStale   Reason = "evidence-too-old"
	ReasonEvidenceFuture  Reason = "evidence-from-the-future"
	ReasonKeyBinding      Reason = "key-binding-mismatch"

	// ReasonNoAllowedAlgorithm is a binding hash this build does not
	// compute, or a bound suite offer without the suite the release is
	// wrapped with (contract §10, ErrNoAllowedAlgorithm).
	ReasonNoAllowedAlgorithm Reason = "no-allowed-algorithm"
)

// RefusalError is a release refused because the attestation did not meet
// the key's release condition. It carries no key material.
type RefusalError struct {
	KeyID    string
	ResultID string
	Reason   Reason
	Detail   string
}

func (e *RefusalError) Error() string {
	msg := fmt.Sprintf("keyrelease: key %q not released on attestation result %q: %s", e.KeyID, e.ResultID, e.Reason)
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns ErrReleaseClassRefused for a refusal of the result's
// platform class, root class or vTPM boundary, ErrNoAllowedAlgorithm for
// ReasonNoAllowedAlgorithm, and nil otherwise.
func (e *RefusalError) Unwrap() error {
	switch e.Reason {
	case ReasonPlatformClass, ReasonRootClassMissing, ReasonRootClassBelowMinimum, ReasonVTPMBoundary:
		return ErrReleaseClassRefused
	case ReasonNoAllowedAlgorithm:
		return ErrNoAllowedAlgorithm
	}
	return nil
}

// AuditError is an audit sink failure. A release the sink could not
// record is withheld.
type AuditError struct {
	Err error
}

func (e *AuditError) Error() string { return "keyrelease: audit: " + e.Err.Error() }

func (e *AuditError) Unwrap() error { return e.Err }
