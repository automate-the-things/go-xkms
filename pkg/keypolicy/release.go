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

	// raw is the condition as it was read, compacted, when it was read in
	// an old stored form, with no member this version does not know, and
	// encoding what it decodes to does not give those bytes back; nil
	// otherwise. While the condition
	// still holds what raw decodes to, it encodes as raw, so a stored
	// record re-encodes to its stored bytes and a guarded write of it
	// compares equal.
	raw json.RawMessage

	// legacyLaunch is the launch_measurements array as it was read when it
	// was stored in the old {name, digest} form, nil otherwise. While
	// LaunchMeasurements still holds what it decodes to, the condition
	// releases nothing (legacyLaunchFault).
	legacyLaunch json.RawMessage

	// legacyZeroAge reports that max_evidence_age_seconds was read as an
	// explicit 0, as the store wrote it before the field had omitempty.
	// While MaxEvidenceAgeSeconds is still 0, the condition encodes it back
	// and releases nothing.
	legacyZeroAge bool
}

// UnmarshalJSON decodes a condition with its launch measurements in either
// stored form: the bare base64 digests written now, or the {name, digest}
// objects written before, whose digests it keeps. A policy record stored in
// the old form still loads. The old form required unique names, not unique
// digests, so a digest it names twice is kept once.
func (c *ReleaseCondition) UnmarshalJSON(data []byte) error {
	type plain ReleaseCondition
	var doc struct {
		*plain
		LaunchMeasurements    json.RawMessage `json:"launch_measurements,omitempty"`
		MaxEvidenceAgeSeconds *int64          `json:"max_evidence_age_seconds,omitempty"`
	}
	doc.plain = (*plain)(c)
	c.raw = nil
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
	c.LaunchMeasurements, c.legacyLaunch = digests, nil
	if legacy {
		c.legacyLaunch = slices.Clone(doc.LaunchMeasurements)
	}
	if !legacy && !c.legacyZeroAge {
		return nil
	}
	// A condition in an old stored form keeps the bytes it was read from,
	// so a guarded write of its record compares equal to the stored bytes
	// in whatever member order they were written. A member this version
	// does not know is never written back: the record is written in the
	// current form, without it.
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	for name := range members {
		if !releaseConditionMember(name) {
			return nil
		}
	}
	var read bytes.Buffer
	if err := json.Compact(&read, data); err != nil {
		return err
	}
	enc, err := c.encode()
	if err != nil {
		return err
	}
	if !bytes.Equal(enc, read.Bytes()) {
		c.raw = read.Bytes()
	}
	return nil
}

// releaseConditionMember reports whether name is the JSON member of a
// ReleaseCondition field, matched as the decoder matches it, ignoring case.
func releaseConditionMember(name string) bool {
	typ := reflect.TypeFor[ReleaseCondition]()
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() {
			continue
		}
		member, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if member == "" {
			member = f.Name
		}
		if strings.EqualFold(member, name) {
			return true
		}
	}
	return false
}

// MarshalJSON encodes the condition as it was read while it still holds
// what it was read as, so a stored record re-encodes to its stored bytes,
// in whichever form they were written. A condition changed since, or never
// read, is encoded in the current form: launch measurements as bare base64
// digests, and an explicit zero evidence age, read and still zero, kept.
func (c ReleaseCondition) MarshalJSON() ([]byte, error) {
	if c.raw != nil && c.unchangedSinceRead() {
		return slices.Clone(c.raw), nil
	}
	return c.encode()
}

// encode encodes the condition in the current form, ignoring the bytes it
// was read from. An explicit zero evidence age that was read and is still
// zero is written back as zero, after the other fields, so it still
// releases nothing when read again.
func (c ReleaseCondition) encode() ([]byte, error) {
	type plain ReleaseCondition
	if !c.legacyZeroAge || c.MaxEvidenceAgeSeconds != 0 {
		return json.Marshal(plain(c))
	}
	zero := int64(0)
	return json.Marshal(struct {
		plain
		MaxEvidenceAgeSeconds *int64 `json:"max_evidence_age_seconds"`
	}{plain: plain(c), MaxEvidenceAgeSeconds: &zero})
}

// unchangedSinceRead reports whether the condition still holds what raw,
// the bytes it was read from, decodes to.
func (c ReleaseCondition) unchangedSinceRead() bool {
	var read ReleaseCondition
	if err := json.Unmarshal(c.raw, &read); err != nil {
		return false
	}
	was, err := read.encode()
	if err != nil {
		return false
	}
	now, err := c.encode()
	return err == nil && bytes.Equal(was, now)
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
// could not admit any evidence safely: it is nil, names no platform class or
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
