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
	"reflect"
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
	// release the key. It must be positive.
	MaxEvidenceAgeSeconds int64 `json:"max_evidence_age_seconds"`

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

// releaseConditionFields and launchMeasurementFields are the decoded types
// without their UnmarshalJSON methods.
type (
	releaseConditionFields  ReleaseCondition
	launchMeasurementFields LaunchMeasurement
)

// UnmarshalJSON sets the fields of c that data gives and keeps every field
// data omits, as the decoder does for any struct, so an update decoded onto
// a stored condition never drops a restriction it does not name. A whole
// replacement decodes into a fresh ReleaseCondition. A list data gives is
// decoded into fresh storage: a list c shares with another condition is
// never written into, and [null] never keeps the entry it would overwrite.
// A member given as null keeps the field (fieldGiven).
// A field the condition does not define is refused, whatever decoder calls
// this, so an unknown restriction is never ignored, and so is a member data
// names twice (objectMembers). A null data leaves c as it was.
func (c *ReleaseCondition) UnmarshalJSON(data []byte) error {
	var given releaseConditionFields
	if err := decodeStrict(data, &given); err != nil {
		return err
	}
	keys, err := objectMembers(data)
	if err != nil {
		return err
	}
	merged := releaseConditionFields(*c)
	dst := reflect.ValueOf(&merged).Elem()
	src := reflect.ValueOf(given)
	for i := range dst.NumField() {
		if fieldGiven(keys, dst.Type().Field(i)) {
			dst.Field(i).Set(src.Field(i))
		}
	}
	*c = ReleaseCondition(merged)
	return nil
}

// fieldGiven reports whether keys, the object members of the decoded data,
// name f, matching its JSON name case-insensitively as the decoder does,
// with a value other than null. A null member keeps the field of the
// condition decoded onto, as the decoder keeps a string it is given null
// for: an update never lowers a stored minimum root class, drops a list of
// restrictions or zeroes the age by naming it null.
// objectMembers returns the members of the JSON object data, or nil for a
// null data. A member named twice, matching case-insensitively as the
// decoder does, is refused: the decoder takes the last value given and keeps
// the field for a null one, so a repeated name could set a field one way and
// have it judged as given another, and a null after an explicit minimum
// root class would keep the lower one stored.
func objectMembers(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, nil
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("release condition is not a JSON object")
	}
	members := make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := tok.(string)
		for k := range members {
			if strings.EqualFold(k, name) {
				return nil, fmt.Errorf("release condition member %q is given more than once", name)
			}
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		members[name] = v
	}
	return members, nil
}

func fieldGiven(keys map[string]json.RawMessage, f reflect.StructField) bool {
	name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
	for k, v := range keys {
		if strings.EqualFold(k, name) {
			return !bytes.Equal(bytes.TrimSpace(v), []byte("null"))
		}
	}
	return false
}

// UnmarshalJSON replaces m with the launch measurement data gives, refusing
// a field it does not define.
func (m *LaunchMeasurement) UnmarshalJSON(data []byte) error {
	var f launchMeasurementFields
	if err := decodeStrict(data, &f); err != nil {
		return err
	}
	*m = LaunchMeasurement(f)
	return nil
}

// decodeStrict decodes the JSON value data into v, refusing a field v does
// not define.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// MaxEvidenceAge returns MaxEvidenceAgeSeconds as a duration.
func (c *ReleaseCondition) MaxEvidenceAge() time.Duration {
	return time.Duration(c.MaxEvidenceAgeSeconds) * time.Second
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
// reference values, has a non-positive maximum age, carries an unnamed,
// empty or repeated launch measurement, names an unknown root class or vTPM
// boundary, accepts a virtual result without a boundary, or
// names a boundary without accepting a virtual result. A maximum age too
// large to be a time.Duration is refused too.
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
	if reason := c.validAge(); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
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

// maxEvidenceAgeSeconds is the largest whole-second maximum evidence age a
// time.Duration holds; MaxEvidenceAge of a larger one would overflow to a
// negative duration and refuse every release as stale.
const maxEvidenceAgeSeconds = int64(math.MaxInt64 / time.Second)

// validAge refuses a maximum evidence age above maxEvidenceAgeSeconds.
func (c *ReleaseCondition) validAge() string {
	if c.MaxEvidenceAgeSeconds > maxEvidenceAgeSeconds {
		return fmt.Sprintf("maximum evidence age %d seconds exceeds %d", c.MaxEvidenceAgeSeconds, maxEvidenceAgeSeconds)
	}
	return ""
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
	for _, b := range c.VTPMBoundaries {
		if !claims.ValidVTPMBoundary(b) {
			return fmt.Sprintf("unknown vTPM boundary %q", b)
		}
	}
	return ""
}

// validateWrite is Validate with the checks a write adds: a condition
// written refuses a repeated vTPM boundary. Validate, the check the release
// applies, does not, so a condition stored with a repeat before writes
// refused it still releases as it did.
func (c *ReleaseCondition) validateWrite() error {
	if err := c.Validate(); err != nil {
		return err
	}
	seen := make(map[string]struct{}, len(c.VTPMBoundaries))
	for _, b := range c.VTPMBoundaries {
		if _, dup := seen[b]; dup {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("vTPM boundary %q is repeated", b)}
		}
		seen[b] = struct{}{}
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
