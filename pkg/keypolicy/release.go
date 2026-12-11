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

// ReleaseCondition is the attestation a workload must present before the
// key is released to it (SPEC row attested-key-release, #2822). It is a
// field of the key's Policy, stored with the record.
//
// A release also always requires that the appraised measurement log records
// no policy exception; that requirement has no switch.
type ReleaseCondition struct {
	// PlatformClasses are the hardware classes whose evidence may release
	// the key. A class is a name an evidence format is registered under,
	// not a fixed list.
	PlatformClasses []string `json:"platform_classes"`

	// ReferenceValues are the names of stored reference values the evidence
	// must have been appraised against.
	ReferenceValues []string `json:"reference_values"`

	// LaunchMeasurements are digests the evidence must report, by name.
	LaunchMeasurements []LaunchMeasurement `json:"launch_measurements,omitempty"`

	// MaxEvidenceAgeSeconds is the oldest evidence, in seconds, that may
	// release the key. It must be positive.
	MaxEvidenceAgeSeconds int64 `json:"max_evidence_age_seconds"`
}

// LaunchMeasurement is one launch measurement a release requires.
type LaunchMeasurement struct {
	Name   string `json:"name"`
	Digest []byte `json:"digest"`
}

// MaxEvidenceAge returns MaxEvidenceAgeSeconds as a duration.
func (c *ReleaseCondition) MaxEvidenceAge() time.Duration {
	return time.Duration(c.MaxEvidenceAgeSeconds) * time.Second
}

// Validate reports an *InvalidReleaseConditionError when the condition
// could not admit any evidence safely: it is nil, names no platform class or
// reference values, has a non-positive maximum age, or carries an unnamed,
// empty or repeated launch measurement.
func (c *ReleaseCondition) Validate() error {
	if c == nil {
		return &InvalidReleaseConditionError{Reason: "no release condition"}
	}
	if reason := validNames("platform class", c.PlatformClasses); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if reason := validNames("reference values", c.ReferenceValues); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if c.MaxEvidenceAgeSeconds <= 0 {
		return &InvalidReleaseConditionError{Reason: "maximum evidence age must be positive"}
	}
	seen := make(map[string]struct{}, len(c.LaunchMeasurements))
	for i, m := range c.LaunchMeasurements {
		if strings.TrimSpace(m.Name) == "" {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("launch measurement %d has no name", i)}
		}
		if len(m.Digest) == 0 {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("launch measurement %q has no digest", m.Name)}
		}
		if _, dup := seen[m.Name]; dup {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("launch measurement %q is repeated", m.Name)}
		}
		seen[m.Name] = struct{}{}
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

// InvalidReleaseConditionError reports a release condition that cannot
// admit evidence safely.
type InvalidReleaseConditionError struct {
	Reason string
}

func (e *InvalidReleaseConditionError) Error() string {
	return "keypolicy: invalid release condition: " + e.Reason
}
