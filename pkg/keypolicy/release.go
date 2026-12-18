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
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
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
	// release the key. Zero means the age was not given, and a release is
	// judged against the server's configured maximum (attested-key-release
	// contract §5). A given age must be positive and fit a time.Duration: a
	// stored record that gives zero or null (as every record written before
	// the age could be omitted does when it set none) is invalid and
	// releases nothing.
	MaxEvidenceAgeSeconds int64 `json:"max_evidence_age_seconds,omitempty"`

	// emptyAgeGiven records that a decoded record gave the age as zero or
	// null, so Validate refuses it and encoding writes it back as given
	// while the age is still zero. Setting a positive age repairs it.
	emptyAgeGiven bool

	// MinRootClass is the lowest root class whose result may release the
	// key. Empty means platform-rooted, never virtual, so a record stored
	// before the field existed releases nothing to a virtual TPM.
	MinRootClass claims.RootClass `json:"min_root_class,omitempty"`

	// VTPMBoundaries are the virtual TPM boundaries accepted for a virtual
	// result. They are named only when MinRootClass accepts virtual, and
	// then at least one is required.
	VTPMBoundaries []string `json:"vtpm_boundaries,omitempty"`
}

// LaunchMeasurement is one launch measurement a release requires.
type LaunchMeasurement struct {
	Name   string `json:"name"`
	Digest []byte `json:"digest"`
}

// launchMeasurementFields is a LaunchMeasurement without its methods.
type launchMeasurementFields LaunchMeasurement

// UnmarshalJSON reads a launch measurement, refusing a field it does not
// define.
func (m *LaunchMeasurement) UnmarshalJSON(data []byte) error {
	return decodeStrict(data, (*launchMeasurementFields)(m))
}

// cloneLaunchMeasurements copies ms and each digest, so decoding into the
// copy never writes into a digest another condition holds.
func cloneLaunchMeasurements(ms []LaunchMeasurement) []LaunchMeasurement {
	if ms == nil {
		return nil
	}
	out := make([]LaunchMeasurement, len(ms))
	for i, m := range ms {
		out[i] = LaunchMeasurement{Name: m.Name, Digest: slices.Clone(m.Digest)}
	}
	return out
}

// decodeStrict decodes the single JSON value data into v, refusing any field
// v does not define.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// MaxEvidenceAge returns MaxEvidenceAgeSeconds as a duration: zero when
// the condition does not give the age, and then a release is judged against
// the server's configured maximum.
func (c *ReleaseCondition) MaxEvidenceAge() time.Duration {
	return time.Duration(c.MaxEvidenceAgeSeconds) * time.Second
}

// maxEvidenceAgeSecondsLimit is the largest age in seconds a time.Duration
// holds.
const maxEvidenceAgeSecondsLimit = int64(math.MaxInt64 / int64(time.Second))

// releaseConditionJSON is the encoded form of a ReleaseCondition: its
// fields, with the age as a pointer so a given zero is written as given.
type releaseConditionJSON struct {
	*releaseConditionFields
	MaxEvidenceAgeSeconds *int64 `json:"max_evidence_age_seconds,omitempty"`
}

// releaseConditionDecode is the decoded form of a ReleaseCondition: its
// fields, with the age kept raw. The decoder matches the age's name as it
// matches every field's, case-insensitively, so the age is present exactly
// when the decoder read it, null included.
//
// The lists are kept raw too, so a given list is decoded into fresh storage:
// decoding onto the receiver's list would reuse its elements, and the
// decoder leaves an element unchanged when it reads null, so [null] would
// keep the old entry. Only an omitted list keeps the receiver's.
type releaseConditionDecode struct {
	*releaseConditionFields
	PlatformClasses       json.RawMessage `json:"platform_classes"`
	ReferenceValues       json.RawMessage `json:"reference_values"`
	LaunchMeasurements    json.RawMessage `json:"launch_measurements"`
	VTPMBoundaries        json.RawMessage `json:"vtpm_boundaries"`
	MaxEvidenceAgeSeconds json.RawMessage `json:"max_evidence_age_seconds"`
}

// decodeGivenList decodes raw into *dst through fresh storage when the
// list was given; an omitted list (raw nil) leaves *dst as it is.
func decodeGivenList[T any](raw json.RawMessage, dst *[]T) error {
	if raw == nil {
		return nil
	}
	var fresh []T
	if err := decodeStrict(raw, &fresh); err != nil {
		return err
	}
	*dst = fresh
	return nil
}

type releaseConditionFields ReleaseCondition

// MarshalJSON writes the age when it is given, a given empty age as zero.
func (c ReleaseCondition) MarshalJSON() ([]byte, error) {
	w := releaseConditionJSON{releaseConditionFields: (*releaseConditionFields)(&c)}
	if c.MaxEvidenceAgeSeconds != 0 || c.emptyAgeGiven {
		w.MaxEvidenceAgeSeconds = &c.MaxEvidenceAgeSeconds
	}
	return json.Marshal(w)
}

// UnmarshalJSON reads a condition onto the receiver, keeping every field
// the input omits and refusing a field the condition does not define, so an
// unknown restriction is never ignored, and records whether an empty age (zero or null) was given
// rather than omitted.
func (c *ReleaseCondition) UnmarshalJSON(data []byte) error {
	// Decode onto a copy of the receiver, as the decoder does for a struct
	// without this method, so a field the input omits keeps its value. An
	// omitted list keeps a copy of the receiver's, so the result never shares
	// an array with another condition; a given list is decoded fresh.
	fields := releaseConditionFields(*c)
	fields.PlatformClasses = slices.Clone(c.PlatformClasses)
	fields.ReferenceValues = slices.Clone(c.ReferenceValues)
	fields.LaunchMeasurements = cloneLaunchMeasurements(c.LaunchMeasurements)
	fields.VTPMBoundaries = slices.Clone(c.VTPMBoundaries)
	w := releaseConditionDecode{releaseConditionFields: &fields}
	if err := decodeStrict(data, &w); err != nil {
		return err
	}
	for _, err := range []error{
		decodeGivenList(w.PlatformClasses, &fields.PlatformClasses),
		decodeGivenList(w.ReferenceValues, &fields.ReferenceValues),
		decodeGivenList(w.LaunchMeasurements, &fields.LaunchMeasurements),
		decodeGivenList(w.VTPMBoundaries, &fields.VTPMBoundaries),
	} {
		if err != nil {
			return err
		}
	}
	if w.MaxEvidenceAgeSeconds != nil {
		// The age is given: null and zero are given and empty.
		var age *int64
		if err := json.Unmarshal(w.MaxEvidenceAgeSeconds, &age); err != nil {
			return err
		}
		fields.MaxEvidenceAgeSeconds = 0
		if age != nil {
			fields.MaxEvidenceAgeSeconds = *age
		}
		fields.emptyAgeGiven = fields.MaxEvidenceAgeSeconds == 0
	}
	*c = ReleaseCondition(fields)
	return nil
}

// EffectiveMinRootClass returns MinRootClass, or platform-rooted when it is
// empty.
func (c *ReleaseCondition) EffectiveMinRootClass() claims.RootClass {
	if c.MinRootClass == "" {
		return claims.RootPlatformRooted
	}
	return c.MinRootClass
}

// Validate reports an *InvalidReleaseConditionError when the condition
// could not admit any evidence safely: it is nil, names no platform class or
// reference values, gives a maximum age that is not positive or does not fit
// a time.Duration, or carries
// an unnamed, empty or repeated launch measurement, names an unknown root
// class or vTPM boundary or repeats one, accepts a virtual result without a
// boundary, or names a boundary without accepting a virtual result. An
// omitted maximum age is valid: the attested-key-release contract (§5)
// defines it as the server's configured maximum, which the release path
// applies. A given zero or null is not an omission and is refused.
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
	if c.MaxEvidenceAgeSeconds < 0 || (c.MaxEvidenceAgeSeconds == 0 && c.emptyAgeGiven) {
		return &InvalidReleaseConditionError{Reason: "maximum evidence age must be positive"}
	}
	if c.MaxEvidenceAgeSeconds > maxEvidenceAgeSecondsLimit {
		return &InvalidReleaseConditionError{Reason: fmt.Sprintf("maximum evidence age exceeds %d seconds", maxEvidenceAgeSecondsLimit)}
	}
	if reason := c.validRootClass(); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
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

// validRootClass checks MinRootClass and VTPMBoundaries: a known class, and
// boundaries named exactly when a virtual result is accepted, each of them
// known.
func (c *ReleaseCondition) validRootClass() string {
	if c.MinRootClass != "" && !c.MinRootClass.Valid() {
		return fmt.Sprintf("unknown root class %q", c.MinRootClass)
	}
	virtual := c.EffectiveMinRootClass() == claims.RootVirtual
	if virtual && len(c.VTPMBoundaries) == 0 {
		return "a virtual root class needs at least one vTPM boundary"
	}
	if !virtual && len(c.VTPMBoundaries) > 0 {
		return "vTPM boundaries named but a virtual root class is not accepted"
	}
	seen := make(map[string]struct{}, len(c.VTPMBoundaries))
	for _, b := range c.VTPMBoundaries {
		if !claims.ValidVTPMBoundary(b) {
			return fmt.Sprintf("unknown vTPM boundary %q", b)
		}
		if _, dup := seen[b]; dup {
			return fmt.Sprintf("vTPM boundary %q is repeated", b)
		}
		seen[b] = struct{}{}
	}
	return ""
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
