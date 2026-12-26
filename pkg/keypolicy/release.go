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
	"maps"
	"math"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// OpReleaseKey is the operation a release is governed by
// (docs/attested-key-release/engineering.md section 5). A policy cannot
// name it yet, so only a key that restricts no operation is released; the
// release_key verb makes it nameable.
const OpReleaseKey Operation = "release_key"

// ReleaseCondition is the attestation a workload must present before the
// key is released to it (SPEC row attested-key-release, #2822;
// docs/attested-key-release/engineering.md section 5). It is a field of the
// key's Policy, stored with the record.
//
// A release also always requires that the appraised measurement log records
// no policy exception; that requirement has no switch.
type ReleaseCondition struct {
	// PlatformClasses are the hardware classes whose evidence may release
	// the key. A class is a name an evidence format is registered under,
	// not a fixed list. At least one is required.
	PlatformClasses []string `json:"platform_classes"`

	// ReferenceValues are the names of stored reference values the evidence
	// must have been appraised against. At least one is required.
	ReferenceValues []string `json:"reference_values"`

	// LaunchMeasurements are digests each of which must appear as a launch
	// entry in the measurement log the evidence covers. Empty means no
	// launch condition: a node-level key.
	LaunchMeasurements [][]byte `json:"launch_measurements,omitempty"`

	// MinTCB is the lowest trusted computing base a class's evidence may
	// report, by platform class. A class it does not name has no floor
	// beyond its reference values'.
	MinTCB map[string]TCB `json:"min_tcb,omitempty"`

	// MaxEvidenceAgeSeconds is the oldest evidence, in seconds from the
	// release nonce's issue, that may release the key. Zero means the
	// server's configured maximum; a negative value is refused.
	MaxEvidenceAgeSeconds int64 `json:"max_evidence_age_seconds,omitempty"`

	// MinRootClass is the lowest root class whose result may release the
	// key. Empty means platform-rooted, never virtual, so a record stored
	// before the field existed releases nothing to a virtual TPM.
	MinRootClass claims.RootClass `json:"min_root_class,omitempty"`

	// VTPMBoundaries are the virtual TPM boundaries accepted for a virtual
	// result. They are named only when MinRootClass accepts virtual, and
	// then at least one is required.
	VTPMBoundaries []string `json:"vtpm_boundaries,omitempty"`

	// legacyLaunch is the launch_measurements array as it was read when it
	// was stored in the old {name, digest} form, nil otherwise.
	legacyLaunch json.RawMessage

	// legacyZeroAge reports that max_evidence_age_seconds was read as an
	// explicit 0, as the store wrote it before the field had omitempty.
	legacyZeroAge bool

	// unknown holds the members the condition was read with that this build
	// has no field for, by name, nil when there are none. Each may restrict
	// the release in a way this build cannot check, so the condition
	// releases nothing. They stay, and are encoded, when another field
	// changes: only a new condition without them drops the restriction.
	unknown map[string]json.RawMessage

	// stored is the condition's JSON as it was read, for a condition in an
	// old form or read from the store in bytes this build would not write,
	// nil otherwise. While the condition still holds what it decodes to, it
	// encodes back to this JSON, so a guarded write of a stored record
	// compares equal to it. json.Marshal compacts the JSON and escapes <, >
	// and & in it: a record stored with whitespace or with one of those
	// raw does not compare equal, and a guarded write of it is refused.
	stored json.RawMessage
}

// releaseConditionFields are the JSON names of the condition's fields.
var releaseConditionFields = func() []string {
	var names []string
	for f := range reflect.TypeFor[ReleaseCondition]().Fields() {
		if f.IsExported() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			names = append(names, name)
		}
	}
	return names
}()

// unknownMembers returns the members of the condition document data that
// name none of its fields, comparing names as encoding/json does, without
// regard to case. It returns nil when there are none.
func unknownMembers(data []byte) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return nil, err
	}
	maps.DeleteFunc(members, func(name string, _ json.RawMessage) bool {
		return slices.ContainsFunc(releaseConditionFields, func(f string) bool { return strings.EqualFold(f, name) })
	})
	if len(members) == 0 {
		return nil, nil
	}
	return members, nil
}

// UnmarshalJSON decodes a condition with its launch measurements in either
// stored form: the bare base64 digests written now, or the {name, digest}
// objects written before, whose digests it keeps. A policy record stored in
// the old form still loads. The old form required unique names, not unique
// digests, so a digest it names twice is kept once. A member this build has
// no field for is kept too, and Validate refuses the condition for it.
func (c *ReleaseCondition) UnmarshalJSON(data []byte) error {
	type plain ReleaseCondition
	var doc struct {
		*plain
		LaunchMeasurements    json.RawMessage `json:"launch_measurements,omitempty"`
		MaxEvidenceAgeSeconds *int64          `json:"max_evidence_age_seconds,omitempty"`
	}
	doc.plain = (*plain)(c)
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	c.MaxEvidenceAgeSeconds, c.legacyZeroAge = 0, false
	if doc.MaxEvidenceAgeSeconds != nil {
		c.MaxEvidenceAgeSeconds = *doc.MaxEvidenceAgeSeconds
		c.legacyZeroAge = c.MaxEvidenceAgeSeconds == 0
	}
	digests, legacy, err := decodeLaunchMeasurements(doc.LaunchMeasurements)
	if err != nil {
		return err
	}
	unknown, err := unknownMembers(data)
	if err != nil {
		return err
	}
	c.LaunchMeasurements, c.legacyLaunch, c.unknown, c.stored = digests, nil, unknown, nil
	if legacy {
		c.legacyLaunch = slices.Clone(doc.LaunchMeasurements)
	}
	if legacy || c.legacyZeroAge {
		c.stored = slices.Clone(data)
	}
	return nil
}

// MarshalJSON encodes a condition that keeps its stored bytes as those
// bytes while it is unchanged, and any other in the current form, its
// launch measurements as bare base64 digests. A changed condition that
// still holds the launch measurements of the old form, the explicit zero
// evidence age or members this build does not know encodes those as they
// were read: each releases nothing, and must not read back as a condition
// that does.
func (c ReleaseCondition) MarshalJSON() ([]byte, error) {
	if c.unchanged() {
		return slices.Clone(c.stored), nil
	}
	enc, err := c.marshalFields()
	if err != nil || len(c.unknown) == 0 {
		return enc, err
	}
	unknown, err := json.Marshal(c.unknown)
	if err != nil {
		return nil, err
	}
	return joinObjects(enc, unknown), nil
}

// joinObjects returns one JSON object with the members of a followed by
// those of b, two objects json.Marshal encoded with no member in common.
func joinObjects(a, b []byte) []byte {
	members := [][]byte{a[1 : len(a)-1], b[1 : len(b)-1]}
	members = slices.DeleteFunc(members, func(m []byte) bool { return len(m) == 0 })
	return slices.Concat([]byte{'{'}, bytes.Join(members, []byte{','}), []byte{'}'})
}

// marshalFields encodes the condition's fields, without its unknown members.
func (c ReleaseCondition) marshalFields() ([]byte, error) {
	type plain ReleaseCondition
	oldLaunch, zeroAge := c.legacyLaunchUnchanged(), c.legacyZeroAge && c.MaxEvidenceAgeSeconds == 0
	if !oldLaunch && !zeroAge {
		return json.Marshal(plain(c))
	}
	doc := struct {
		plain
		LaunchMeasurements    any    `json:"launch_measurements,omitempty"`
		MaxEvidenceAgeSeconds *int64 `json:"max_evidence_age_seconds,omitempty"`
	}{plain: plain(c)}
	if oldLaunch {
		doc.LaunchMeasurements = c.legacyLaunch
	} else if len(c.LaunchMeasurements) > 0 {
		doc.LaunchMeasurements = c.LaunchMeasurements
	}
	if zeroAge || c.MaxEvidenceAgeSeconds != 0 {
		doc.MaxEvidenceAgeSeconds = &c.MaxEvidenceAgeSeconds
	}
	return json.Marshal(doc)
}

// unchanged reports whether the condition has its stored bytes and still
// holds what they decode to.
func (c ReleaseCondition) unchanged() bool {
	if c.stored == nil {
		return false
	}
	var read ReleaseCondition
	return json.Unmarshal(c.stored, &read) == nil && c.equal(&read)
}

// equal reports whether c and o are the same condition, in the same stored
// form of its launch measurements and evidence age and with the same
// unknown members; the bytes either was read from do not count.
func (c *ReleaseCondition) equal(o *ReleaseCondition) bool {
	if c == nil || o == nil {
		return c == o
	}
	a, b := *c, *o
	a.stored, b.stored = nil, nil
	return reflect.DeepEqual(a, b)
}

// legacyLaunchUnchanged reports whether the condition was read with launch
// measurements in the old form and still holds the digests that form
// decodes to, so MarshalJSON writes the stored form back.
func (c ReleaseCondition) legacyLaunchUnchanged() bool {
	if c.legacyLaunch == nil {
		return false
	}
	read, _, err := decodeLaunchMeasurements(c.legacyLaunch)
	return err == nil && slices.EqualFunc(read, c.LaunchMeasurements, bytes.Equal)
}

// decodeLaunchMeasurements decodes a launch_measurements array and reports
// whether any entry was in the old {name, digest} form. An old-form digest
// already decoded is dropped. An absent or null array is nil.
func decodeLaunchMeasurements(raw json.RawMessage) (digests [][]byte, legacy bool, err error) {
	var entries []json.RawMessage
	if err := json.Unmarshal(orNull(raw), &entries); err != nil {
		return nil, false, fmt.Errorf("keypolicy: launch measurements: %w", err)
	}
	if entries == nil {
		return nil, false, nil
	}
	digests = make([][]byte, 0, len(entries))
	for i, entry := range entries {
		d, old, err := decodeLaunchMeasurement(entry)
		if err != nil {
			return nil, false, fmt.Errorf("keypolicy: launch measurement %d: %w", i, err)
		}
		legacy = legacy || old
		if old && slices.ContainsFunc(digests, func(o []byte) bool { return bytes.Equal(o, d) }) {
			continue
		}
		digests = append(digests, d)
	}
	return digests, legacy, nil
}

// orNull returns raw, or a JSON null when raw is empty.
func orNull(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	return raw
}

// decodeLaunchMeasurement decodes one launch measurement: a base64 digest,
// or the old {name, digest} object, which old reports.
func decodeLaunchMeasurement(raw json.RawMessage) (digest []byte, old bool, err error) {
	if trimmed := bytes.TrimLeft(raw, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		var obj struct {
			Digest []byte `json:"digest"`
		}
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, true, err
		}
		return obj.Digest, true, nil
	}
	var d []byte
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, false, err
	}
	return d, false, nil
}

// legacyLaunchFault returns why launch measurements c was read with in the
// old {name, digest} form release nothing: each named the measurement its
// digest had to equal, which a digest matched against any launch entry no
// longer checks, so the owner rewrites them as digests first. It returns ""
// when c was not read in the old form or its launch measurements have
// changed since.
func (c *ReleaseCondition) legacyLaunchFault() string {
	if c.legacyLaunch == nil {
		return ""
	}
	read, _, err := decodeLaunchMeasurements(c.legacyLaunch)
	if err != nil || !slices.EqualFunc(read, c.LaunchMeasurements, bytes.Equal) {
		return ""
	}
	return "launch measurements are stored by name; rewrite them as digests"
}

// TCB is a class-specific trusted computing base level: the security
// version number of each of its components, by component name. One TCB
// meets another when it reports every component the other names at the
// same or a higher version.
type TCB map[string]uint64

// Meets reports whether t is at or above floor: every component floor
// names is in t at a version no lower.
func (t TCB) Meets(floor TCB) bool {
	for name, want := range floor {
		got, ok := t[name]
		if !ok || got < want {
			return false
		}
	}
	return true
}

// MaxEvidenceAge returns MaxEvidenceAgeSeconds as a duration; zero means
// the server's configured maximum.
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
// could not admit any evidence safely: it is nil, was read with a field this
// build does not know and so cannot check, names no platform class or
// reference values, has a negative maximum age, carries an empty or
// repeated launch measurement, a TCB floor for a class it does not admit
// or with an unnamed or no component, names an unknown root class or vTPM
// boundary, accepts a virtual result without a boundary, or names a
// boundary without accepting a virtual result. A maximum age too
// large to be a time.Duration is refused too.
func (c *ReleaseCondition) Validate() error {
	if c == nil {
		return &InvalidReleaseConditionError{Reason: "no release condition"}
	}
	if len(c.unknown) > 0 {
		return &InvalidReleaseConditionError{Reason: fmt.Sprintf("unknown field %q", slices.Sorted(maps.Keys(c.unknown))[0])}
	}
	if reason := validNames("platform class", c.PlatformClasses); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if reason := validNames("reference values", c.ReferenceValues); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if c.MaxEvidenceAgeSeconds < 0 {
		return &InvalidReleaseConditionError{Reason: "maximum evidence age is negative"}
	}
	// A zero age stored before zero meant the server's maximum released
	// nothing, and stays so until it is changed.
	if c.legacyZeroAge && c.MaxEvidenceAgeSeconds == 0 {
		return &InvalidReleaseConditionError{Reason: "maximum evidence age is zero"}
	}
	// Launch measurements stored in the old form release nothing until
	// they are rewritten as digests.
	if reason := c.legacyLaunchFault(); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if reason := c.validAge(); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	if reason := c.validRootClass(); reason != "" {
		return &InvalidReleaseConditionError{Reason: reason}
	}
	for i, d := range c.LaunchMeasurements {
		if len(d) == 0 {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("launch measurement %d is empty", i)}
		}
		if slices.IndexFunc(c.LaunchMeasurements[:i], func(o []byte) bool { return bytes.Equal(o, d) }) >= 0 {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("launch measurement %d is repeated", i)}
		}
	}
	for class, floor := range c.MinTCB {
		if !slices.Contains(c.PlatformClasses, class) {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("minimum TCB for class %q the condition does not admit", class)}
		}
		if len(floor) == 0 {
			return &InvalidReleaseConditionError{Reason: fmt.Sprintf("minimum TCB for class %q names no component", class)}
		}
		for name := range floor {
			if strings.TrimSpace(name) == "" {
				return &InvalidReleaseConditionError{Reason: fmt.Sprintf("minimum TCB for class %q has an unnamed component", class)}
			}
		}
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
