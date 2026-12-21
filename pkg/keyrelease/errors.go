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

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
)

var (
	// ErrNilRegistry is returned by NewReleaser without a format registry.
	ErrNilRegistry = errors.New("keyrelease: nil evidence format registry")

	// ErrNilNonces is returned by NewReleaser without a nonce store.
	ErrNilNonces = errors.New("keyrelease: nil release nonce store")

	// ErrNilAuditSink is returned by NewReleaser without an audit sink.
	ErrNilAuditSink = errors.New("keyrelease: nil audit sink")
	// ErrNilRecords is returned by NewReleaser without a policy record
	// store.
	ErrNilRecords = errors.New("keyrelease: nil policy record store")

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
)

// The refusals of docs/attested-key-release/engineering.md section 10. A
// *RefusalError wraps exactly one of them, or ErrReleaseNonceInvalid
// (challenge.go) or ErrNoAllowedAlgorithm (binding.go).
var (
	// ErrReleaseNotPermitted: decision step 1, the caller is not
	// authenticated, or the key's principal lists, status, expiry or usage
	// limit, or the release_key operation, do not allow it.
	ErrReleaseNotPermitted = errors.New("keyrelease: release not permitted")

	// ErrNoReleasePolicy: step 2, the key has no (valid) release
	// condition.
	ErrNoReleasePolicy = errors.New("keyrelease: key has no release condition")

	// ErrReleaseClassUnsupported: step 4, the evidence format is not
	// registered in this build, or is not a release target.
	ErrReleaseClassUnsupported = errors.New("keyrelease: evidence format is not a release target")

	// ErrEvidenceRefused: step 5, an appraisal check failed or was absent.
	// It is the appraisal package's error, so one name maps on every
	// transport.
	ErrEvidenceRefused = appraisal.ErrEvidenceRefused

	// ErrCollateralUnavailable: step 5, vendor collateral is missing or
	// expired. It is the collateral cache's error.
	ErrCollateralUnavailable = collateral.ErrCollateralUnavailable

	// ErrEvidenceNotBound: step 6, the evidence does not bind the nonce,
	// the algorithm parameters or the recipient key.
	ErrEvidenceNotBound = errors.New("keyrelease: evidence does not bind the release")

	// ErrReleaseClassRefused: step 7, the result's platform class, TCB,
	// root class or vTPM boundary does not meet the condition.
	ErrReleaseClassRefused = errors.New("keyrelease: release class refused")

	// ErrLaunchMeasurementAbsent: step 8, the measurement log does not
	// replay, or a required launch digest is not in it.
	ErrLaunchMeasurementAbsent = errors.New("keyrelease: launch measurement absent")

	// ErrPolicyExceptionPresent: step 9, the condition does not allow
	// exceptions and the log holds one.
	ErrPolicyExceptionPresent = errors.New("keyrelease: policy exception present")

	// ErrEvidenceStale: the evidence is older than the maximum evidence
	// age, measured from the nonce's issue.
	ErrEvidenceStale = errors.New("keyrelease: evidence too old")
)

// refusalNames are the section 10 names a refusal is audited and mapped
// by, in decision order.
var refusalNames = []struct {
	err  error
	name string
}{
	{ErrReleaseNotPermitted, "ErrReleaseNotPermitted"},
	{ErrNoReleasePolicy, "ErrNoReleasePolicy"},
	{ErrReleaseNonceInvalid, "ErrReleaseNonceInvalid"},
	{ErrEvidenceStale, "ErrEvidenceStale"},
	{ErrReleaseClassUnsupported, "ErrReleaseClassUnsupported"},
	{ErrCollateralUnavailable, "ErrCollateralUnavailable"},
	{ErrEvidenceRefused, "ErrEvidenceRefused"},
	{ErrNoAllowedAlgorithm, "ErrNoAllowedAlgorithm"},
	{ErrEvidenceNotBound, "ErrEvidenceNotBound"},
	{ErrReleaseClassRefused, "ErrReleaseClassRefused"},
	{ErrLaunchMeasurementAbsent, "ErrLaunchMeasurementAbsent"},
	{ErrPolicyExceptionPresent, "ErrPolicyExceptionPresent"},
}

// ErrorName returns the section 10 name of the refusal err wraps, or ""
// when it wraps none.
func ErrorName(err error) string {
	for _, n := range refusalNames {
		if errors.Is(err, n.err) {
			return n.name
		}
	}
	return ""
}

// RefusalError is a release refused at one step of the decision. Err is
// the section 10 error of that step; Detail names the failing check and
// never a reference value or key material.
type RefusalError struct {
	KeyID    string
	ResultID string
	Err      error
	Detail   string
}

func (e *RefusalError) Error() string {
	msg := fmt.Sprintf("keyrelease: key %q not released on attestation result %q: %s", e.KeyID, e.ResultID, ErrorName(e.Err))
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns the section 10 error, so errors.Is matches it. A refusal
// of the result's platform class, TCB, root class or vTPM boundary
// unwraps to ErrReleaseClassRefused.
func (e *RefusalError) Unwrap() error { return e.Err }

// AuditError is an audit sink failure. A release the sink could not
// record is withheld.
type AuditError struct {
	Err error
}

func (e *AuditError) Error() string { return "keyrelease: audit: " + e.Err.Error() }

func (e *AuditError) Unwrap() error { return e.Err }
