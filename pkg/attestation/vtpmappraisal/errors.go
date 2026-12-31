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

// Refusals of a vTPM appraisal, in the order the appraisal runs its checks.
// Each is returned wrapped with its cause.
var (
	// ErrAppraiserConfig: the Appraiser has no results store, no quote
	// appraiser, no endorsement intermediate or no result issuer.
	ErrAppraiserConfig = errors.New("vtpm appraisal: appraiser is not configured")

	// ErrHostResultMissing: no result is stored for the caller's tenant
	// and exactly this host attestation key certificate.
	ErrHostResultMissing = errors.New("vtpm appraisal: no stored host attestation result")
	// ErrHostNotVerified: the stored host result is not verified.
	ErrHostNotVerified = errors.New("vtpm appraisal: stored host result is not verified")
	// ErrHostAKCheckMissing: the stored host result has no passing
	// attestation key certificate check.
	ErrHostAKCheckMissing = errors.New("vtpm appraisal: stored host result has no passing attestation key check")
	// ErrHostAKRefused: the host AK certificate, with the intermediates
	// delivered with it, does not chain now to the tenant's AK anchors
	// the platform trust-root store has not withdrawn.
	ErrHostAKRefused = errors.New("vtpm appraisal: host attestation key certificate refused")
	// ErrHostQuoteCheckMissing: the stored host result has no passing
	// quote check.
	ErrHostQuoteCheckMissing = errors.New("vtpm appraisal: stored host result has no passing quote check")
	// ErrHostBootCheckMissing: the stored host result has no passing
	// baseline (boot) check.
	ErrHostBootCheckMissing = errors.New("vtpm appraisal: stored host result has no passing boot check")
	// ErrHostEventLogCheckMissing: the stored host result has no passing
	// event-log check: the host's boot event log was not replayed against
	// its quote (step 1 of the vm appraisal order), or did not match.
	ErrHostEventLogCheckMissing = errors.New("vtpm appraisal: stored host result has no passing event-log check")
	// ErrHostNotAffirming: a check of the stored host result is absent or
	// forged, so the result warns or contraindicates.
	ErrHostNotAffirming = errors.New("vtpm appraisal: stored host result does not affirm")
	// ErrHostResultTooOld: the stored host result is older than the
	// Appraiser's limit, or dated after the appraisal.
	ErrHostResultTooOld = errors.New("vtpm appraisal: stored host result is too old")
	// ErrHostEKMissing: no host EK certificate was given.
	ErrHostEKMissing = errors.New("vtpm appraisal: no host EK certificate")
	// ErrHostEKRefused: the host EK certificate does not chain to the
	// tenant's EK anchors.
	ErrHostEKRefused = errors.New("vtpm appraisal: host EK certificate refused")
	// ErrHostEKRevokedIntermediate: the host EK certificate was issued by a
	// TPM endorsement intermediate the tenant's records now revoke.
	ErrHostEKRevokedIntermediate = errors.New("vtpm appraisal: host EK certificate is of a revoked tenant endorsement intermediate")
	// ErrHostIsVirtual: the host EK or AK certificate carries the virtual
	// TPM policy, or the stored host result has root class virtual: the
	// host is itself a virtual TPM.
	ErrHostIsVirtual = errors.New("vtpm appraisal: host is a virtual TPM")
	// ErrHostEKNotOfHostAK: the host AK certificate's permanent identifier
	// is not the host EK certificate's.
	ErrHostEKNotOfHostAK = errors.New("vtpm appraisal: host EK certificate is not the host attestation key's")

	// ErrVTPMEKMissing: no vTPM EK certificate was given.
	ErrVTPMEKMissing = errors.New("vtpm appraisal: no vTPM EK certificate")
	// ErrVTPMEKIssuer: the vTPM EK certificate does not chain to the
	// endorsement intermediate.
	ErrVTPMEKIssuer = errors.New("vtpm appraisal: vTPM EK certificate is not issued under the endorsement intermediate")
	// ErrVTPMEKManufacturerRooted: the vTPM EK certificate chains to a
	// manufacturer root and not to the endorsement intermediate.
	ErrVTPMEKManufacturerRooted = errors.New("vtpm appraisal: vTPM EK certificate chains to a manufacturer root")
	// ErrVTPMEKNotVirtual: the vTPM EK certificate lacks the virtual TPM
	// policy.
	ErrVTPMEKNotVirtual = errors.New("vtpm appraisal: vTPM EK certificate lacks the virtual TPM policy")
	// ErrVTPMEKSubject: the vTPM EK certificate's subject is not
	// vm:<id>@host:<digest>.
	ErrVTPMEKSubject = errors.New("vtpm appraisal: malformed vTPM EK certificate subject")
	// ErrVTPMEKOtherHost: the vTPM EK certificate names another host's EK.
	ErrVTPMEKOtherHost = errors.New("vtpm appraisal: vTPM EK certificate names another host")

	// ErrVTPMAKMissing: no vTPM AK certificate was given.
	ErrVTPMAKMissing = errors.New("vtpm appraisal: no vTPM attestation key certificate")
	// ErrVTPMAKRefused: the vTPM AK certificate does not chain to the
	// tenant's AK anchors or is not a restricted TPM key's.
	ErrVTPMAKRefused = errors.New("vtpm appraisal: vTPM attestation key certificate refused")
	// ErrVTPMAKNotVirtual: the vTPM AK certificate lacks the virtual TPM
	// policy.
	ErrVTPMAKNotVirtual = errors.New("vtpm appraisal: vTPM attestation key certificate lacks the virtual TPM policy")
	// ErrVTPMAKNotOfEK: the vTPM AK certificate's permanent identifier is
	// not the vTPM EK certificate's.
	ErrVTPMAKNotOfEK = errors.New("vtpm appraisal: vTPM attestation key certificate is not the vTPM EK's")

	// ErrBindingHash: the evidence parameters name a binding hash the
	// binding digest (keyrelease.VTPMBindingDigest) does not compute.
	ErrBindingHash = errors.New("vtpm appraisal: binding hash refused")
	// ErrBindingQuoteMissing: the VM evidence carries no binding quote.
	ErrBindingQuoteMissing = errors.New("vtpm appraisal: no binding quote")
	// ErrBindingQuoteRefused: the binding quote does not verify under the
	// key of the host AK certificate with the binding digest's qualifying
	// data (keyrelease.VTPMQuoteQualifyingData) in its bank.
	ErrBindingQuoteRefused = errors.New("vtpm appraisal: binding quote refused")
	// ErrHostRestarted: the binding quote's reset or restart counter is
	// not the stored host result's: the host TPM was reset or restarted
	// since it was appraised.
	ErrHostRestarted = errors.New("vtpm appraisal: host restarted since its stored result")
	// ErrBindingQuoteStale: the binding quote's clock is older than the
	// stored host result's.
	ErrBindingQuoteStale = errors.New("vtpm appraisal: binding quote is older than the stored host result")

	// ErrReferenceValuesMissing: no reference values were named, or none
	// are stored and endorsed under the name.
	ErrReferenceValuesMissing = errors.New("vtpm appraisal: no reference values for the VM")
	// ErrVMQuoteRefused: the VM quote does not verify under the vTPM
	// attestation key over the nonce.
	ErrVMQuoteRefused = errors.New("vtpm appraisal: VM quote refused")
	// ErrVMRegisterNotInReferenceValues: a quoted VM register is not in
	// the reference values.
	ErrVMRegisterNotInReferenceValues = errors.New("vtpm appraisal: VM register not in the reference values")
	// ErrGenerationSourceMissing: the Appraiser has no generation source.
	ErrGenerationSourceMissing = errors.New("vtpm appraisal: no vTPM generation source")
	// ErrGenerationUnknown: the generation source has no state generation
	// for the VM.
	ErrGenerationUnknown = errors.New("vtpm appraisal: vTPM state generation unknown for the VM")
	// ErrGenerationRollback: GenerationRecords holds a higher generation
	// for the VM than the one to record.
	ErrGenerationRollback = errors.New("vtpm appraisal: vTPM state generation is below the recorded one")
	// ErrGenerationInvalid: a generation of zero, or a VMRef that does not
	// name a tenant, a host EK and a VM.
	ErrGenerationInvalid = errors.New("vtpm appraisal: not a vTPM state generation of a named VM")
	// ErrGenerationRecordFormat: the stored generation record has a format
	// version this code does not read, or holds no generation.
	ErrGenerationRecordFormat = errors.New("vtpm appraisal: vTPM state generation record not readable")
	// ErrGenerationStore: the generation records cannot be opened, read or
	// written.
	ErrGenerationStore = errors.New("vtpm appraisal: vTPM state generation records unavailable")
)
