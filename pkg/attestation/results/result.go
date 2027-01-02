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

package results

import (
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// Layer names the attester layer a result judges.
type Layer string

const (
	// LayerHardware is the device identity: the endorsement and
	// attestation-key chains (TPM) or the key attestation chain (Android).
	LayerHardware Layer = "hardware"
	// LayerFirmware is the firmware stages a stage table names. It has a
	// result only when the appraisal made firmware stage claims; it rests
	// on the same quote, event log and baseline as the boot layer.
	LayerFirmware Layer = "firmware"
	// LayerBoot is the measured boot: the signed quote, the event log and
	// the reference-value baseline.
	LayerBoot Layer = "boot"
	// LayerOS is the operating system: the kernel's IMA measurement list
	// (the check ima-log) and the claims it yields. It has a result
	// whenever the appraisal was given a list, anchored or not, so a
	// relying party tells an unanchored list from no list.
	LayerOS Layer = "os"
	// LayerNode is where the instance runs, as its cloud provider's signed
	// identity document states it. It has a result whenever the appraisal
	// was given a document, and that result never affirms: a document is
	// the provider's word, not evidence about the platform.
	LayerNode = Layer(claims.LayerNode)
	// LayerVM is a virtual machine judged through its virtual TPM: the
	// vTPM's certificates, the host's binding quote and the VM's quote,
	// never above the host's own result.
	LayerVM = Layer(claims.LayerVM)
)

// Attester classes: the evidence format the appraisal judged.
const (
	ClassTPM2                  = "tpm2"
	ClassAndroidKeyAttestation = "android-key-attestation"
	// ClassProviderDocument is a cloud provider's signed identity document,
	// the class of the node layer's result.
	ClassProviderDocument = "provider-document"
)

// Basis is what a result's verdict rests on: the checks of its layer and
// the endorsements and reference values those checks used.
type Basis struct {
	Checks          []appraisal.AppraisalCheck `json:"checks"`
	ReferenceValues string                     `json:"reference-values,omitempty"`
	ManifestID      string                     `json:"manifest-id,omitempty"`
	Signer          string                     `json:"signer,omitempty"`
	BaselineSource  string                     `json:"baseline-source,omitempty"`
	TrustAnchor     string                     `json:"trust-anchor,omitempty"`
	BootState       string                     `json:"boot-state,omitempty"`
	// IMAMeasurements and IMAPolicyExceptions are the os layer's claims,
	// ima_measurements and ima_policy_exceptions: set on its result only,
	// and serialized under those registered names.
	IMAMeasurements     *appraisal.IMAMeasurements `json:"ima_measurements,omitempty"`
	IMAPolicyExceptions []string                   `json:"ima_policy_exceptions,omitempty"`
	// Stages are the layer's stage claims, when a stage table named any.
	Stages appraisal.StageList `json:"stages,omitempty"`
	// UEFI are the layer's claims of a PC or UEFI platform's log, which
	// need no stage table.
	UEFI appraisal.StageList `json:"uefi,omitempty"`
	// HostAppraisal is the identifier of the host's appraisal a vm layer
	// result rests on.
	HostAppraisal string `json:"host-appraisal,omitempty"`
}

// Result is one layer's attestation result, the JWS payload the Issuer
// signs.
type Result struct {
	ID          string    `json:"jti"`
	Issuer      string    `json:"iss"`
	Tenant      string    `json:"tenant"`
	IssuedAt    int64     `json:"iat"`
	ExpiresAt   int64     `json:"exp"`
	AppraisedAt time.Time `json:"appraised-at"`
	// Appraisal is the ID of the appraisal the result was issued for
	// (AttestationResult.ID), set only when the appraisal issues an os
	// result (an IMA list was supplied): its results share it, so a relying
	// party ties the os result to the quote and boot results and an audit
	// finds the stored result. Empty for any other appraisal, whose
	// layer tokens carry no shared identifier, and when the appraisal has
	// no ID.
	Appraisal   string      `json:"appraisal,omitempty"`
	Layer       Layer       `json:"layer"`
	Class       string      `json:"class"`
	Status      Tier        `json:"status"`
	TrustVector TrustVector `json:"trust-vector"`
	Basis       Basis       `json:"basis"`

	// RootClass is what the TPM's keys are rooted in, set from
	// certificates only; a result signed before it was carried has none.
	RootClass claims.RootClass `json:"root.class,omitempty"`
	// VTPMBoundary, VTPMGeneration, HostClass and HostResult describe a
	// virtual TPM (layer vm): where it runs, its state generation, how its
	// host protects guest memory, and the tier of the host's result.
	VTPMBoundary   string `json:"vtpm.boundary,omitempty"`
	VTPMGeneration uint64 `json:"vtpm.generation,omitempty"`
	HostClass      string `json:"host.class,omitempty"`
	HostResult     Tier   `json:"host.result,omitempty"`

	// Placement is what the provider document says about where the instance
	// runs, set on the node layer's result only. Its claims are there only
	// when its outcome is pass, and one the document does not state is
	// absent.
	Placement *appraisal.Placement `json:"placement,omitempty"`
	// Endorser is the provider whose signature vouches for the placement
	// claims (aws, gcp or azure); empty when Placement carries no claim,
	// since nobody then vouches for one.
	Endorser string `json:"endorser,omitempty"`
}

// layerChecks returns the checks of ar that belong to layer, skipping the
// ones that did not run.
func layerChecks(ar *appraisal.AttestationResult, layer Layer) []appraisal.AppraisalCheck {
	var out []appraisal.AppraisalCheck
	for _, c := range ar.Checks {
		l := checkLayer(c.Name)
		if c.Name == appraisal.AppraisalCheckIMALog && imaInBootLayer(ar, c) {
			l = LayerBoot
		}
		if c.Outcome == appraisal.AppraisalSkipped || l != layer {
			continue
		}
		out = append(out, c)
	}
	return out
}

// imaInBootLayer reports whether the ima-log check c is also judged with
// the boot layer's measurements. Every list has the os layer's result; a
// list that was judged (anchored: register 10 may then have left the fixed
// comparison, and the list replaced it) or that is forged is part of the
// boot layer too, like the launch log. An unanchored list leaves register
// 10 in the fixed comparison, so the boot layer does not depend on it.
func imaInBootLayer(ar *appraisal.AttestationResult, c appraisal.AppraisalCheck) bool {
	if c.Outcome == appraisal.AppraisalForged {
		return true
	}
	m := ar.IMAMeasurements
	return m != nil && !m.Unanchored
}

func checkLayer(name string) Layer {
	switch name {
	case appraisal.AppraisalCheckEKCertificate, appraisal.AppraisalCheckAKCertificate,
		appraisal.AppraisalCheckAndroidKey:
		return LayerHardware
	case appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckEventLog,
		appraisal.AppraisalCheckBaseline, appraisal.AppraisalCheckLaunchLog:
		// The launch log replays quoted registers, so it is judged with
		// the boot layer's measurements: a forged launch log is never
		// left out of a signed result.
		return LayerBoot
	default:
		return ""
	}
}

// judge folds the named checks into one claim, the worst value the outcome
// table gives them: any forged check contraindicates, any absent one warns,
// passing ones affirm, and no named check makes no claim. An outcome outside
// the table, which Issuer.Results refuses first, contraindicates.
func judge(checks []appraisal.AppraisalCheck, names ...string) Value {
	worst := ValueNoClaim
	for _, c := range checks {
		if !slices.Contains(names, c.Name) {
			continue
		}
		v, ok := outcomeValues[c.Outcome]
		if !ok {
			return ValueContraindicated
		}
		if tierRank(v.Tier()) > tierRank(worst.Tier()) {
			worst = v
		}
	}
	return worst
}

func classOf(ar *appraisal.AttestationResult) string {
	for _, c := range ar.Checks {
		if c.Name == appraisal.AppraisalCheckAndroidKey && c.Outcome != appraisal.AppraisalSkipped {
			return ClassAndroidKeyAttestation
		}
	}
	return ClassTPM2
}

// layerResults builds the unsigned result of every layer ar has a check
// for, hardware first, and then the node layer's when ar carries a
// placement. A virtual TPM's appraisal has no hardware layer: its hardware
// is the host's, judged in the vm layer (Issuer.IssueVM). A placement alone
// is no appraised layer: it is stated beside the evidence or not at all.
func layerResults(ar *appraisal.AttestationResult) []Result {
	class := classOf(ar)
	var out []Result
	if checks := layerChecks(ar, LayerHardware); len(checks) > 0 && ar.RootClass != claims.RootVirtual {
		v := TrustVector{
			Hardware: judge(checks, appraisal.AppraisalCheckEKCertificate,
				appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckAndroidKey),
			InstanceIdentity: judge(checks, appraisal.AppraisalCheckAKCertificate,
				appraisal.AppraisalCheckAndroidKey),
		}
		// A TPM's hardware claim affirms only when the appraisal tied the
		// attestation key to an EK certificate under a TPM manufacturer or
		// the endorsement intermediate; a verified AK alone says nothing
		// about the hardware behind it.
		if class == ClassTPM2 && v.Hardware == ValueAffirming &&
			ar.RootClass != claims.RootHardwareRooted && ar.RootClass != claims.RootPlatformRooted {
			v.Hardware = ValueWarning
		}
		out = append(out, Result{
			Layer: LayerHardware, Class: class, TrustVector: v, Status: v.Status(), RootClass: ar.RootClass,
			Basis: Basis{Checks: checks, TrustAnchor: ar.TrustAnchor, BootState: ar.BootState},
		})
	}
	if checks := layerChecks(ar, LayerBoot); len(checks) > 0 {
		// The firmware stages rest on the boot layer's evidence, so they
		// have a result of their own only when the appraisal made them:
		// an appraisal without firmware claims keeps its two results. Their
		// basis is the quote, the event log and the baseline: a container
		// launch log judges what ran after the firmware, so its failure
		// stays in the boot result.
		// The claims of a PC or UEFI log are firmware claims too, with or
		// without a stage table.
		if len(ar.FirmwareStages) > 0 || len(ar.UEFIFirmware) > 0 {
			out = append(out, measuredResult(ar, LayerFirmware, class, firmwareChecks(checks), ar.FirmwareStages, ar.UEFIFirmware))
		}
		out = append(out, measuredResult(ar, LayerBoot, class, checks, ar.BootStages, ar.UEFIBoot))
	}
	if ar.IMAMeasurements != nil {
		// A list was supplied: its os result is issued whatever the list
		// proved, carrying its claims and its check.
		var checks []appraisal.AppraisalCheck
		for _, c := range ar.Checks {
			if c.Name == appraisal.AppraisalCheckIMALog && c.Outcome != appraisal.AppraisalSkipped {
				checks = append(checks, c)
			}
		}
		if len(checks) == 0 {
			checks = []appraisal.AppraisalCheck{{Name: appraisal.AppraisalCheckIMALog, Outcome: appraisal.AppraisalAbsent, Reason: "the appraisal carries no ima-log check"}}
		}
		v := TrustVector{Executables: judge(checks, appraisal.AppraisalCheckIMALog)}
		out = append(out, Result{
			Layer: LayerOS, Class: class, TrustVector: v, Status: v.Status(),
			Basis: Basis{
				Checks: checks, ReferenceValues: ar.ReferenceValues, ManifestID: ar.ManifestID,
				Signer: ar.Signer, IMAMeasurements: ar.IMAMeasurements,
				IMAPolicyExceptions: ar.IMAPolicyExceptions,
			},
		})
	}
	if ar.Placement != nil && len(out) > 0 {
		out = append(out, placementResult(ar.Placement))
	}
	return out
}

// placementResult is the node layer's result: what the provider document
// says, endorsed by the provider and apart from the results the evidence
// gives. A verified document makes no trustworthiness claim, so the status
// is none and never affirming; any other outcome is valued as a check's is
// (a forged document contraindicates, one that could not be judged warns)
// and carries no placement claim. The document is no check of the
// appraisal, so the basis has none.
func placementResult(p *appraisal.Placement) Result {
	r := Result{
		Layer: LayerNode, Class: ClassProviderDocument,
		Basis:     Basis{Checks: []appraisal.AppraisalCheck{}},
		Placement: &appraisal.Placement{Outcome: p.Outcome, Detail: p.Detail},
	}
	if p.Outcome == appraisal.AppraisalPass {
		stated := *p
		r.Placement, r.Endorser = &stated, p.InfrastructureProvider
	} else {
		r.TrustVector.SourcedData = judge(
			[]appraisal.AppraisalCheck{{Name: ClassProviderDocument, Outcome: p.Outcome}}, ClassProviderDocument)
	}
	r.Status = r.TrustVector.Status()
	return r
}

// firmwareChecks is the basis of the firmware result: the boot layer's
// checks without the launch-log and ima-log checks, which judge runtime
// launches and the files the kernel read after boot.
func firmwareChecks(checks []appraisal.AppraisalCheck) []appraisal.AppraisalCheck {
	var out []appraisal.AppraisalCheck
	for _, c := range checks {
		if c.Name != appraisal.AppraisalCheckLaunchLog && c.Name != appraisal.AppraisalCheckIMALog {
			out = append(out, c)
		}
	}
	return out
}

// measuredResult is the result of a measured layer: the quote, the event
// log and the baseline, with the layer's stage claims and its PC and UEFI
// claims. A stage that is unlisted or absent, or an event that is
// unclassified, keeps the layer's executables from affirming.
func measuredResult(ar *appraisal.AttestationResult, layer Layer, class string, checks []appraisal.AppraisalCheck, stages, uefi appraisal.StageList) Result {
	judged := layerBaseline(ar, checks, stages)
	v := TrustVector{
		InstanceIdentity: judge(judged, appraisal.AppraisalCheckQuote),
		Executables: judge(judged, appraisal.AppraisalCheckEventLog,
			appraisal.AppraisalCheckBaseline, appraisal.AppraisalCheckLaunchLog,
			appraisal.AppraisalCheckIMALog),
		Configuration: judge(judged, appraisal.AppraisalCheckBaseline),
	}
	if (!stages.Affirms() || !uefi.Affirms()) && v.Executables == ValueAffirming {
		v.Executables = ValueWarning
	}
	return Result{
		Layer: layer, Class: class, TrustVector: v, Status: v.Status(), RootClass: ar.RootClass,
		Basis: Basis{
			Checks: checks, ReferenceValues: ar.ReferenceValues, ManifestID: ar.ManifestID,
			Signer: ar.Signer, BaselineSource: ar.BaselineSource, Stages: stages, UEFI: uefi,
		},
	}
}

// layerBaseline returns checks as one layer judges them. The appraiser
// makes stage claims only when the stage table's components and final
// values passed, and then leaves the shared baseline absent when either
// layer's stages do not affirm, so the appraisal as a whole is not
// verified. A layer whose own stages affirm is not judged by the other
// layer's unlisted or absent stage: its baseline passes. A layer with no
// stage claims has nothing of its own to affirm and keeps the shared
// verdict. The checks the
// result's basis records are the appraisal's, unchanged.
func layerBaseline(ar *appraisal.AttestationResult, checks []appraisal.AppraisalCheck, stages appraisal.StageList) []appraisal.AppraisalCheck {
	if len(stages) == 0 || !stages.Affirms() {
		return checks
	}
	out := make([]appraisal.AppraisalCheck, len(checks))
	copy(out, checks)
	for i := range out {
		if out[i].Name == appraisal.AppraisalCheckBaseline && out[i].Outcome == appraisal.AppraisalAbsent {
			out[i] = appraisal.AppraisalCheck{Name: appraisal.AppraisalCheckBaseline, Outcome: appraisal.AppraisalPass}
		}
	}
	return out
}
