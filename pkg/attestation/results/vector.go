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

// Package results issues signed, per-layer attestation results (RFC 9334
// section 8.4): after the Verifier appraises evidence, each layer the
// appraisal covered (the hardware identity, the measured boot) gets its own
// result carrying a trustworthiness vector, the attester class and the
// basis the verdict rests on, signed by the Verifier as a JWS.
package results

// Value is one trustworthiness claim value. The ranges follow the
// attestation-results trustworthiness tiers: 0 and 1 make no claim,
// 2..31 affirm, 32..95 warn and 96..127 contraindicate.
type Value int8

const (
	// ValueNoClaim states nothing about the component.
	ValueNoClaim Value = 0
	// ValueAffirming states the component is as the reference expects.
	ValueAffirming Value = 2
	// ValueWarning states the component could not be fully judged: the
	// evidence verified but no reference covered it.
	ValueWarning Value = 32
	// ValueContraindicated states the evidence is present and wrong.
	ValueContraindicated Value = 96
)

// Tier is the trustworthiness tier a value or a result falls in.
type Tier string

const (
	TierNone            Tier = "none"
	TierAffirming       Tier = "affirming"
	TierWarning         Tier = "warning"
	TierContraindicated Tier = "contraindicated"
)

// Tier returns the tier v falls in; a negative or out-of-range value is
// contraindicated, so a malformed claim never reads as trust.
func (v Value) Tier() Tier {
	switch {
	case v == 0 || v == 1:
		return TierNone
	case v >= 2 && v <= 31:
		return TierAffirming
	case v >= 32 && v <= 95:
		return TierWarning
	default:
		return TierContraindicated
	}
}

// tierRank orders tiers from best to worst; a result's status is its
// worst claim.
func tierRank(t Tier) int {
	switch t {
	case TierAffirming:
		return 1
	case TierWarning:
		return 2
	case TierContraindicated:
		return 3
	default:
		return 0
	}
}

// TrustVector is the trustworthiness vector: one claim per attester
// component. A zero claim is omitted.
type TrustVector struct {
	InstanceIdentity Value `json:"instance-identity,omitempty"`
	Configuration    Value `json:"configuration,omitempty"`
	Executables      Value `json:"executables,omitempty"`
	FileSystem       Value `json:"file-system,omitempty"`
	Hardware         Value `json:"hardware,omitempty"`
	RuntimeOpaque    Value `json:"runtime-opaque,omitempty"`
	StorageOpaque    Value `json:"storage-opaque,omitempty"`
	SourcedData      Value `json:"sourced-data,omitempty"`
}

func (v TrustVector) claims() []Value {
	return []Value{
		v.InstanceIdentity, v.Configuration, v.Executables, v.FileSystem,
		v.Hardware, v.RuntimeOpaque, v.StorageOpaque, v.SourcedData,
	}
}

// Status is the worst tier among the vector's claims; a vector with no
// claim is TierNone.
func (v TrustVector) Status() Tier {
	worst := TierNone
	for _, c := range v.claims() {
		if t := c.Tier(); tierRank(t) > tierRank(worst) {
			worst = t
		}
	}
	return worst
}
