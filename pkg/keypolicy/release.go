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

package keypolicy

import (
	"fmt"
	"strings"
	"time"
)

// ReleasePolicy is the release condition of a key (SPEC row
// attested-key-release, #2822; docs/attested-key-release/engineering.md
// section 5): the attestation a workload must present before ReleaseKey
// returns the key to it. It is a field of the key's Policy, stored with
// the record; a key without one is never released.
type ReleasePolicy struct {
	// PlatformClasses are the hardware classes whose appraised evidence
	// may release the key. A class is a name the registry of evidence
	// formats holds, not a fixed list. At least one is required.
	PlatformClasses []string `json:"platform_classes"`

	// ReferenceValues are the names of stored reference values the
	// evidence must have been appraised against. At least one is required.
	ReferenceValues []string `json:"reference_values"`

	// LaunchMeasurements are digests each of which must appear as a launch
	// entry in the measurement log the evidence covers. Empty means no
	// launch condition (a node-level key).
	LaunchMeasurements [][]byte `json:"launch_measurements,omitempty"`

	// ForbidExceptions refuses a release when the measurement log holds a
	// policy-exception entry since boot. False means exceptions do not
	// block.
	ForbidExceptions bool `json:"forbid_exceptions,omitempty"`

	// MinTCB is the lowest TCB the evidence may report, in its platform
	// class's own encoding. Empty means the reference values' floor applies
	// alone.
	MinTCB []byte `json:"min_tcb,omitempty"`

	// MaxEvidenceAge is the oldest evidence, measured from the issue of
	// the release nonce, that may release the key. Zero means the server's
	// configured maximum.
	MaxEvidenceAge time.Duration `json:"max_evidence_age,omitempty"`
}

// Validate reports an *InvalidReleasePolicyError when the condition could
// not admit any evidence safely: it is nil, names no platform class or
// reference values, has a negative maximum age, or carries an empty or
// repeated launch measurement. A policy carrying such a condition is not
// written.
func (c *ReleasePolicy) Validate() error {
	if c == nil {
		return &InvalidReleasePolicyError{Reason: "no release condition"}
	}
	if reason := validNames("platform class", c.PlatformClasses); reason != "" {
		return &InvalidReleasePolicyError{Reason: reason}
	}
	if reason := validNames("reference values", c.ReferenceValues); reason != "" {
		return &InvalidReleasePolicyError{Reason: reason}
	}
	if c.MaxEvidenceAge < 0 {
		return &InvalidReleasePolicyError{Reason: "maximum evidence age must not be negative"}
	}
	seen := make(map[string]struct{}, len(c.LaunchMeasurements))
	for i, d := range c.LaunchMeasurements {
		if len(d) == 0 {
			return &InvalidReleasePolicyError{Reason: fmt.Sprintf("launch measurement %d is empty", i)}
		}
		if _, dup := seen[string(d)]; dup {
			return &InvalidReleasePolicyError{Reason: fmt.Sprintf("launch measurement %d is repeated", i)}
		}
		seen[string(d)] = struct{}{}
	}
	return nil
}

func validNames(what string, names []string) string {
	if len(names) == 0 {
		return "no " + what + " named"
	}
	for _, n := range names {
		if strings.TrimSpace(n) == "" {
			return "blank " + what + " name"
		}
	}
	return ""
}

// InvalidReleasePolicyError reports a release condition that cannot
// admit evidence safely.
type InvalidReleasePolicyError struct {
	Reason string
}

func (e *InvalidReleasePolicyError) Error() string {
	return "keypolicy: invalid release condition: " + e.Reason
}
