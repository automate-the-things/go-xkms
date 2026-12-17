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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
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
)

// Attester classes: the evidence format the appraisal judged.
const (
	ClassTPM2                  = "tpm2"
	ClassAndroidKeyAttestation = "android-key-attestation"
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
	// Stages are the layer's stage claims, when a stage table named any.
	Stages appraisal.StageList `json:"stages,omitempty"`
}

// Result is one layer's attestation result, the JWS payload the Issuer
// signs.
type Result struct {
	ID          string      `json:"jti"`
	Issuer      string      `json:"iss"`
	Tenant      string      `json:"tenant"`
	IssuedAt    int64       `json:"iat"`
	ExpiresAt   int64       `json:"exp"`
	AppraisedAt time.Time   `json:"appraised-at"`
	Layer       Layer       `json:"layer"`
	Class       string      `json:"class"`
	Status      Tier        `json:"status"`
	TrustVector TrustVector `json:"trust-vector"`
	Basis       Basis       `json:"basis"`
}

// layerChecks returns the checks of ar that belong to layer, skipping the
// ones that did not run.
func layerChecks(ar *appraisal.AttestationResult, layer Layer) []appraisal.AppraisalCheck {
	var out []appraisal.AppraisalCheck
	for _, c := range ar.Checks {
		if c.Outcome == appraisal.AppraisalSkipped || checkLayer(c.Name) != layer {
			continue
		}
		out = append(out, c)
	}
	return out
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

// judge folds the named checks into one claim: any forged check
// contraindicates, any absent one warns, passing ones affirm, and no
// named check makes no claim.
func judge(checks []appraisal.AppraisalCheck, names ...string) Value {
	v := ValueNoClaim
	for _, c := range checks {
		if !contains(names, c.Name) {
			continue
		}
		switch c.Outcome {
		case appraisal.AppraisalForged:
			return ValueContraindicated
		case appraisal.AppraisalAbsent:
			v = ValueWarning
		case appraisal.AppraisalPass:
			if v == ValueNoClaim {
				v = ValueAffirming
			}
		}
	}
	return v
}

func contains(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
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
// for, hardware first.
func layerResults(ar *appraisal.AttestationResult) []Result {
	class := classOf(ar)
	var out []Result
	if checks := layerChecks(ar, LayerHardware); len(checks) > 0 {
		v := TrustVector{
			Hardware: judge(checks, appraisal.AppraisalCheckEKCertificate,
				appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckAndroidKey),
			InstanceIdentity: judge(checks, appraisal.AppraisalCheckAKCertificate,
				appraisal.AppraisalCheckAndroidKey),
		}
		out = append(out, Result{
			Layer: LayerHardware, Class: class, TrustVector: v, Status: v.Status(),
			Basis: Basis{Checks: checks, TrustAnchor: ar.TrustAnchor, BootState: ar.BootState},
		})
	}
	if checks := layerChecks(ar, LayerBoot); len(checks) > 0 {
		// The firmware stages rest on the boot layer's evidence, so they
		// have a result of their own only when the appraisal made them:
		// an appraisal without stage claims keeps its two results. Their
		// basis is the quote, the event log and the baseline: a container
		// launch log judges what ran after the firmware, so its failure
		// stays in the boot result.
		if len(ar.FirmwareStages) > 0 {
			out = append(out, measuredResult(ar, LayerFirmware, class, firmwareChecks(checks), ar.FirmwareStages))
		}
		out = append(out, measuredResult(ar, LayerBoot, class, checks, ar.BootStages))
	}
	return out
}

// firmwareChecks is the basis of the firmware result: the boot layer's
// checks without the launch-log check, which judges runtime launches.
func firmwareChecks(checks []appraisal.AppraisalCheck) []appraisal.AppraisalCheck {
	var out []appraisal.AppraisalCheck
	for _, c := range checks {
		if c.Name != appraisal.AppraisalCheckLaunchLog {
			out = append(out, c)
		}
	}
	return out
}

// measuredResult is the result of a measured layer: the quote, the event
// log and the baseline, with the layer's stage claims. A stage that is
// unlisted or absent keeps the layer's executables from affirming.
func measuredResult(ar *appraisal.AttestationResult, layer Layer, class string, checks []appraisal.AppraisalCheck, stages appraisal.StageList) Result {
	v := TrustVector{
		InstanceIdentity: judge(checks, appraisal.AppraisalCheckQuote),
		Executables: judge(checks, appraisal.AppraisalCheckEventLog,
			appraisal.AppraisalCheckBaseline, appraisal.AppraisalCheckLaunchLog),
		Configuration: judge(checks, appraisal.AppraisalCheckBaseline),
	}
	if !stages.Affirms() && v.Executables == ValueAffirming {
		v.Executables = ValueWarning
	}
	return Result{
		Layer: layer, Class: class, TrustVector: v, Status: v.Status(),
		Basis: Basis{
			Checks: checks, ReferenceValues: ar.ReferenceValues, ManifestID: ar.ManifestID,
			Signer: ar.Signer, BaselineSource: ar.BaselineSource, Stages: stages,
		},
	}
}
