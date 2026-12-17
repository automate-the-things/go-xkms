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

package vtpmappraisal

import "errors"

// Refusals of a vTPM appraisal, one per step of the appraisal order, and of
// the key-release class gate. Each is returned wrapped with its cause.
var (
	// ErrHostResultMissing: no host attestation result was given.
	ErrHostResultMissing = errors.New("vtpm appraisal: no host attestation result")
	// ErrHostResultRefused: the host result is for another tenant, has
	// expired, is of an unknown class, or does not affirm or warn.
	ErrHostResultRefused = errors.New("vtpm appraisal: host attestation result refused")
	// ErrBindingQuoteMissing: the VM evidence carries no binding quote.
	ErrBindingQuoteMissing = errors.New("vtpm appraisal: no binding quote")
	// ErrBindingQuoteRefused: the binding quote is not the host's quote of
	// this vTPM's attestation key over this nonce: it is signed by another
	// key (another host's binding quote) or binds another digest.
	ErrBindingQuoteRefused = errors.New("vtpm appraisal: binding quote refused")
	// ErrVMQuoteRefused: the VM quote does not verify under the bound vTPM
	// attestation key over the nonce.
	ErrVMQuoteRefused = errors.New("vtpm appraisal: VM quote refused")
	// ErrBoundaryUnknown: the vTPM boundary is missing or not one this
	// verifier knows.
	ErrBoundaryUnknown = errors.New("vtpm appraisal: unknown vTPM boundary")
	// ErrGenerationMissing: the vTPM state generation is missing.
	ErrGenerationMissing = errors.New("vtpm appraisal: no vTPM state generation")
	// ErrClassBelowPolicy: key release refuses a result whose class is
	// below the policy's class, or whose class or the policy's is unknown.
	ErrClassBelowPolicy = errors.New("vtpm appraisal: result class below the policy's class")
)
