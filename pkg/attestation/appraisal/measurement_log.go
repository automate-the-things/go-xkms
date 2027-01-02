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

package appraisal

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
)

// =============================================================================
// Trust level
// =============================================================================

// TrustLevel is the integrity tier a container launch runs under. Moved
// from go-quicbaas pkg/orchestration.
type TrustLevel int32

// Trust levels, weakest first.
const (
	// TrustLevelDefault is the runtime's default tier.
	TrustLevelDefault TrustLevel = iota
	// TrustLevelNone runs the image with no integrity checks.
	TrustLevelNone
	// TrustLevelPinned requires the image to be pinned by digest.
	TrustLevelPinned
	// TrustLevelAttested also requires a host TPM attestation.
	TrustLevelAttested
	// TrustLevelMeasured also measures the launch into a host PCR and the
	// node measurement log.
	TrustLevelMeasured
)

// String returns the level's name.
func (t TrustLevel) String() string {
	switch t {
	case TrustLevelDefault:
		return "default"
	case TrustLevelNone:
		return "none"
	case TrustLevelPinned:
		return "pinned"
	case TrustLevelAttested:
		return "attested"
	case TrustLevelMeasured:
		return "measured"
	default:
		return "unknown"
	}
}

// IsValid reports whether t is a defined level.
func (t TrustLevel) IsValid() bool {
	return t >= TrustLevelDefault && t <= TrustLevelMeasured
}

// RequiresDigestPin reports whether the level requires a digest-pinned image.
func (t TrustLevel) RequiresDigestPin() bool {
	return t >= TrustLevelPinned
}

// RequiresHostTPM reports whether the level requires a host TPM attestation.
func (t TrustLevel) RequiresHostTPM() bool {
	return t >= TrustLevelAttested
}

// RequiresMeasuredLaunch reports whether the level measures the launch.
func (t TrustLevel) RequiresMeasuredLaunch() bool {
	return t >= TrustLevelMeasured
}

// =============================================================================
// Launch policy and measurement
// =============================================================================

// LaunchPolicy is the policy a measured launch ran under. Its digest is the
// "policy hash" of the launch measurement, so a container started under a
// weaker policy carries a different measured identity than the same image
// and configuration started under a stronger one.
type LaunchPolicy struct {
	// TrustLevel is the resolved integrity tier of the launch.
	TrustLevel TrustLevel `json:"trust_level"`

	// MeasurementPCR is the PCR the launch measurement is extended into.
	MeasurementPCR int `json:"measurement_pcr"`

	// MeasurementBank is the PCR bank the measurement is extended into.
	MeasurementBank string `json:"measurement_bank"`

	// AllowUnsigned names the allow-unsigned grant that admitted an
	// unsigned image; empty for a signed image. It is omitted when empty,
	// so a signed launch's digest does not depend on the field existing.
	AllowUnsigned string `json:"allow_unsigned,omitempty"`
}

// launchPolicyDomain separates the policy digest from every other digest the
// runtime computes.
const launchPolicyDomain = "quicbaas-launch-policy/v1"

// Digest returns the hex SHA-256 of the policy's canonical encoding,
// prefixed "sha256:".
func (p LaunchPolicy) Digest() string {
	encoded, err := json.Marshal(p)
	if err != nil {
		// LaunchPolicy holds only strings and integers; Marshal cannot fail.
		panic(fmt.Sprintf("launch policy encoding: %v", err))
	}
	h := sha256.New()
	h.Write([]byte(launchPolicyDomain))
	h.Write([]byte{0})
	h.Write(encoded)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// launchMeasurementDomain is the version tag of the launch measurement record.
const launchMeasurementDomain = "quicbaas-container-launch/v2"

// LaunchMeasurementRecord returns the data a measured launch extends into its
// PCR: the version tag and the image, configuration and policy digests and
// the trust label, NUL-separated. ReplayMeasurementLog rebuilds it from a log
// entry's fields.
func LaunchMeasurementRecord(imageDigest, configDigest, policyDigest, trustLabel string) []byte {
	var buf bytes.Buffer
	buf.WriteString(launchMeasurementDomain)
	buf.WriteByte(0)
	buf.WriteString(imageDigest)
	buf.WriteByte(0)
	buf.WriteString(configDigest)
	buf.WriteByte(0)
	buf.WriteString(policyDigest)
	buf.WriteByte(0)
	buf.WriteString(trustLabel)
	return buf.Bytes()
}

// =============================================================================
// Node measurement log
// =============================================================================

// ErrMeasurementRegisterNotReset refuses a measured launch on a register not
// at its reset value, with no stored measurement log that replays to it.
// Launches are refused until the next boot; a signed checkpoint of the log
// is not supported.
var ErrMeasurementRegisterNotReset = errors.New("container trust: the measurement register is not at its reset value and no stored measurement log replays to it")

// MeasurementLogEntry is one measured launch recorded in the node
// measurement log.
type MeasurementLogEntry struct {
	// Sequence is the entry's 0-based position in the log.
	Sequence uint64 `json:"sequence"`

	// Kind is MeasurementLogLaunch for a measured launch, or
	// MeasurementLogAnchor for the register's reset value at the log's first
	// use of it. An anchor carries Base and no launch fields.
	Kind string `json:"kind"`

	// Base is the register's value at the anchor, before any logged extend:
	// always the reset value (zero).
	Base []byte `json:"base,omitempty"`

	// Image is the reference the caller asked for.
	Image string `json:"image"`

	// ImageDigest is the content digest that was launched.
	ImageDigest string `json:"image_digest"`

	// ConfigDigest is the deterministic digest of the launch configuration.
	ConfigDigest string `json:"config_digest"`

	// PolicyDigest is the digest of the LaunchPolicy the launch ran under.
	PolicyDigest string `json:"policy_digest"`

	// TrustLabel is the operator-assigned workload identity.
	TrustLabel string `json:"trust_label,omitempty"`

	// AllowUnsigned names the allow-unsigned grant that admitted an
	// unsigned image; empty for a signed launch. It is the audit record of
	// the grant, and PolicyDigest commits to it as well.
	AllowUnsigned string `json:"allow_unsigned,omitempty"`

	// PCR and Bank name the register the measurement was extended into.
	PCR  int    `json:"pcr"`
	Bank string `json:"bank"`

	// Measurement is the exact data extended into the register.
	Measurement []byte `json:"measurement"`

	// RecordedAt is when the entry was recorded. It is not chained: the
	// chain covers what was measured, not when.
	RecordedAt time.Time `json:"recorded_at"`

	// Chain is the hex SHA-256 over the previous entry's Chain and this
	// entry's content; the first entry chains from 32 zero bytes.
	Chain string `json:"chain"`
}

// Measurement log entry kinds.
const (
	// MeasurementLogLaunch is a measured container launch.
	MeasurementLogLaunch = "launch"

	// MeasurementLogAnchor records the register's reset value (zero) at the
	// log's first use of it. A node agent restarted on the same boot
	// continues from its stored log; replay refuses a non-zero anchor.
	MeasurementLogAnchor = "anchor"
)

// MeasurementLogError reports a log that fails verification or replay.
type MeasurementLogError struct {
	Sequence uint64
	Reason   string
}

func (e *MeasurementLogError) Error() string {
	return fmt.Sprintf("measurement log entry %d: %s", e.Sequence, e.Reason)
}

// MeasurementLog is the node's append-only, hash-chained log of measured
// container launches. Every entry matches one PCR extend, so replaying the
// log reproduces the application PCR the node quotes. Moved from
// go-quicbaas pkg/orchestration.
type MeasurementLog struct {
	mu      sync.Mutex
	entries []MeasurementLogEntry
}

// NewMeasurementLog returns an empty node measurement log.
func NewMeasurementLog() *MeasurementLog {
	return &MeasurementLog{}
}

// measurementLogChainDomain separates the chain digest from other digests.
const measurementLogChainDomain = "quicbaas-measurement-log/v1"

// chainDigest computes an entry's Chain from the previous Chain.
func chainDigest(prev []byte, e *MeasurementLogEntry) []byte {
	h := sha256.New()
	h.Write([]byte(measurementLogChainDomain))
	h.Write([]byte{0})
	h.Write(prev)
	for _, field := range []string{
		fmt.Sprintf("%d", e.Sequence), e.Kind, hex.EncodeToString(e.Base), e.Image, e.ImageDigest, e.ConfigDigest,
		e.PolicyDigest, e.TrustLabel, e.AllowUnsigned, fmt.Sprintf("%d", e.PCR), e.Bank,
	} {
		h.Write([]byte{0})
		h.Write([]byte(field))
	}
	h.Write([]byte{0})
	h.Write(e.Measurement)
	return h.Sum(nil)
}

// Record runs extend and, only if it succeeds, appends entry to the log.
// Both happen under the log's lock, so the log's order is the order of the
// extends and a failed extend leaves no entry. The first time the log uses
// entry's register, readBase supplies the register's current value: it
// must be the reset value (all zero), which is appended as an anchor ahead
// of the launch. A register that is not at reset, with no log that replays
// to it, refuses the launch with ErrMeasurementRegisterNotReset before any
// extend. An entry its own replay would refuse is refused before readBase
// or extend runs: an unknown bank with a *PCRBankUnavailableError, and a
// non-canonical digest, a control character in the trust label, or a policy
// digest or measurement its fields do not produce with a
// *MeasurementLogError. So is a base that is not a digest of the bank,
// before extend runs. An extend cannot be undone, and every later replay of
// the register would fail on it.
func (l *MeasurementLog) Record(entry MeasurementLogEntry, readBase func() ([]byte, error), extend func() error) (MeasurementLogEntry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	newHash, err := pcrBankHash(entry.Bank)
	if err != nil {
		return MeasurementLogEntry{}, err
	}
	first := !l.usesRegister(entry.PCR, entry.Bank)
	entry.Kind = MeasurementLogLaunch
	entry.Measurement = append([]byte(nil), entry.Measurement...)
	entry.Sequence = uint64(len(l.entries))
	if first {
		entry.Sequence++ // the anchor goes ahead of the launch
	}
	if err := checkLaunchEntry(&entry); err != nil {
		return MeasurementLogEntry{}, err
	}

	var anchor *MeasurementLogEntry
	if first {
		base, err := readBase()
		if err != nil {
			return MeasurementLogEntry{}, err
		}
		if len(base) != newHash().Size() {
			return MeasurementLogEntry{}, &MeasurementLogError{Sequence: entry.Sequence - 1, Reason: "anchor base is not a " + entry.Bank + " digest"}
		}
		if !isZeroDigest(base) {
			return MeasurementLogEntry{}, ErrMeasurementRegisterNotReset
		}
		anchor = &MeasurementLogEntry{
			Kind: MeasurementLogAnchor,
			Base: append([]byte(nil), base...),
			PCR:  entry.PCR,
			Bank: entry.Bank,
		}
	}
	if err := extend(); err != nil {
		return MeasurementLogEntry{}, err
	}
	if anchor != nil {
		l.appendLocked(*anchor)
	}
	return l.appendLocked(entry), nil
}

// usesRegister reports whether the log already holds an entry for a
// register. The caller holds l.mu.
func (l *MeasurementLog) usesRegister(pcr int, bank string) bool {
	for i := range l.entries {
		if l.entries[i].PCR == pcr && l.entries[i].Bank == bank {
			return true
		}
	}
	return false
}

// appendLocked numbers, timestamps and chains entry onto the log. The
// caller holds l.mu.
func (l *MeasurementLog) appendLocked(entry MeasurementLogEntry) MeasurementLogEntry {
	prev := make([]byte, sha256.Size)
	if n := len(l.entries); n > 0 {
		// Chains this log wrote are always hex.
		prev, _ = hex.DecodeString(l.entries[n-1].Chain)
	}
	entry.Sequence = uint64(len(l.entries))
	entry.RecordedAt = time.Now().UTC()
	entry.Chain = hex.EncodeToString(chainDigest(prev, &entry))
	l.entries = append(l.entries, entry)
	return entry
}

// Entries returns a copy of the log's entries in order.
func (l *MeasurementLog) Entries() []MeasurementLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.copyEntriesLocked()
}

// Snapshot runs fn under the log's lock with a copy of the entries. Record
// holds the same lock across a launch's register read, extend and append, so
// a TPM quote and PCR read taken inside fn see exactly the extends the copy
// records: no launch can land between them.
func (l *MeasurementLog) Snapshot(fn func(entries []MeasurementLogEntry) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fn(l.copyEntriesLocked())
}

// copyEntriesLocked copies the entries; l.mu must be held.
func (l *MeasurementLog) copyEntriesLocked() []MeasurementLogEntry {
	out := make([]MeasurementLogEntry, len(l.entries))
	for i, e := range l.entries {
		e.Measurement = append([]byte(nil), e.Measurement...)
		e.Base = append([]byte(nil), e.Base...)
		out[i] = e
	}
	return out
}

// VerifyMeasurementLog checks that entries are numbered in order and that
// each entry's Chain covers its content and its predecessor.
func VerifyMeasurementLog(entries []MeasurementLogEntry) error {
	prev := make([]byte, sha256.Size)
	for i := range entries {
		e := &entries[i]
		if e.Sequence != uint64(i) {
			return &MeasurementLogError{Sequence: e.Sequence, Reason: fmt.Sprintf("out of order at position %d", i)}
		}
		want := chainDigest(prev, e)
		got, err := hex.DecodeString(e.Chain)
		if err != nil || !bytes.Equal(got, want) {
			return &MeasurementLogError{Sequence: e.Sequence, Reason: "chain digest does not match"}
		}
		prev = want
	}
	return nil
}

// pcrBanks are the supported PCR banks: each bank's name, its hash and the
// constructor of that hash.
var pcrBanks = []struct {
	name    string
	hash    crypto.Hash
	newHash func() hash.Hash
}{
	{"sha256", crypto.SHA256, sha256.New},
	{"sha384", crypto.SHA384, sha512.New384},
	{"sha512", crypto.SHA512, sha512.New},
}

// pcrBankNames returns the names of the supported PCR banks.
func pcrBankNames() []string {
	names := make([]string, 0, len(pcrBanks))
	for _, b := range pcrBanks {
		names = append(names, b.name)
	}
	return names
}

// pcrBankHashes returns the hashes of the supported PCR banks.
func pcrBankHashes() []crypto.Hash {
	hashes := make([]crypto.Hash, 0, len(pcrBanks))
	for _, b := range pcrBanks {
		hashes = append(hashes, b.hash)
	}
	return hashes
}

// pcrBankHash returns the hash constructor of a supported PCR bank.
func pcrBankHash(bank string) (func() hash.Hash, error) {
	for _, b := range pcrBanks {
		if b.name == bank {
			return b.newHash, nil
		}
	}
	return nil, &PCRBankUnavailableError{Requested: bank, Available: pcrBankNames()}
}

// measuredTrustLevels are the trust levels whose launches are measured into
// the node measurement log. ReplayMeasurementLog recovers an entry's level by
// matching its PolicyDigest against these; a new measured tier is added here.
var measuredTrustLevels = []TrustLevel{TrustLevelMeasured}

// checkLaunchEntry rebuilds a launch entry's policy digest and measurement
// from its fields, so a producer cannot change what an entry says (an image,
// a configuration, an allow-unsigned grant) and re-chain it: the hash chain
// is public, the measurement is what the PCR covers.
func checkLaunchEntry(e *MeasurementLogEntry) error {
	if e.ImageDigest == "" {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry has no image_digest"}
	}
	if e.ConfigDigest == "" {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry has no config_digest"}
	}
	// The measured record separates its fields with NUL bytes. Only
	// canonical digests and a label free of control characters make the
	// fields it carries the only ones that encode it: otherwise distinct
	// field values could replay as the same measured bytes.
	if !canonicalDigest(e.ImageDigest) {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry image_digest is not a canonical <algorithm>:<lowercase hex> digest"}
	}
	if !canonicalDigest(e.ConfigDigest) {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry config_digest is not a canonical <algorithm>:<lowercase hex> digest"}
	}
	if strings.IndexFunc(e.TrustLabel, unicode.IsControl) >= 0 {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry trust_label holds a control character"}
	}
	policyMatches := false
	for _, level := range measuredTrustLevels {
		policy := LaunchPolicy{
			TrustLevel:      level,
			MeasurementPCR:  e.PCR,
			MeasurementBank: e.Bank,
			AllowUnsigned:   e.AllowUnsigned,
		}
		if policy.Digest() == e.PolicyDigest {
			policyMatches = true
			break
		}
	}
	if !policyMatches {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry policy_digest does not match its register and allow_unsigned under a measured trust level"}
	}
	if !bytes.Equal(e.Measurement, LaunchMeasurementRecord(e.ImageDigest, e.ConfigDigest, e.PolicyDigest, e.TrustLabel)) {
		return &MeasurementLogError{Sequence: e.Sequence, Reason: "launch entry measurement does not match its image_digest, config_digest, policy_digest and trust_label"}
	}
	return nil
}

// canonicalDigestHexLen is the hex length of each digest algorithm a launch
// entry may name.
var canonicalDigestHexLen = map[string]int{
	"sha256": 2 * sha256.Size,
	"sha384": 2 * sha512.Size384,
	"sha512": 2 * sha512.Size,
}

// canonicalDigest reports whether d is "<algorithm>:<hex>" with a known
// algorithm and exactly its length of lowercase hex: the one spelling of
// a digest, holding no delimiter of the measured record.
func canonicalDigest(d string) bool {
	alg, digest, ok := strings.Cut(d, ":")
	want, known := canonicalDigestHexLen[alg]
	if !ok || !known || len(digest) != want {
		return false
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ReplayMeasurementLog verifies entries and returns the value the PCR at
// pcr in bank holds after every entry for that register is applied in
// order. The register starts at zero; an anchor, which must precede every
// launch on it, carries the zero value and no launch fields (a non-zero
// anchor is refused); each launch extends it as a TPM PCR extend does:
// PCR = H(PCR || H(measurement)).
//
// Each launch entry's measurement and policy digest are checked against its
// fields before it is applied: the measurement must be the one its image,
// configuration and policy digests and trust label produce, and the policy
// digest must be the one its register and allow-unsigned grant produce under
// a measured trust level.
func ReplayMeasurementLog(entries []MeasurementLogEntry, pcr int, bank string) ([]byte, error) {
	newHash, err := pcrBankHash(bank)
	if err != nil {
		return nil, err
	}
	if err := VerifyMeasurementLog(entries); err != nil {
		return nil, err
	}
	value := make([]byte, newHash().Size())
	started := false
	for i := range entries {
		e := &entries[i]
		if e.PCR != pcr || e.Bank != bank {
			continue
		}
		switch e.Kind {
		case MeasurementLogAnchor:
			if started {
				return nil, &MeasurementLogError{Sequence: e.Sequence, Reason: "anchor after the register was first used"}
			}
			if len(e.Base) != len(value) {
				return nil, &MeasurementLogError{Sequence: e.Sequence, Reason: "anchor base is not a " + bank + " digest"}
			}
			if !isZeroDigest(e.Base) {
				return nil, &MeasurementLogError{Sequence: e.Sequence, Reason: "anchor base is not the register's reset value"}
			}
			if e.Image != "" || e.ImageDigest != "" || e.ConfigDigest != "" || e.PolicyDigest != "" ||
				e.TrustLabel != "" || e.AllowUnsigned != "" || len(e.Measurement) != 0 {
				return nil, &MeasurementLogError{Sequence: e.Sequence, Reason: "anchor carries launch fields"}
			}
			value = append([]byte(nil), e.Base...)
		case MeasurementLogLaunch:
			if err := checkLaunchEntry(e); err != nil {
				return nil, err
			}
			h := newHash()
			h.Write(e.Measurement)
			digest := h.Sum(nil)
			h = newHash()
			h.Write(value)
			h.Write(digest)
			value = h.Sum(nil)
		default:
			return nil, &MeasurementLogError{Sequence: e.Sequence, Reason: fmt.Sprintf("unknown entry kind %q", e.Kind)}
		}
		started = true
	}
	return value, nil
}

// launchCoverage is the coverage of ev's launch log once it replayed to
// every register of ev.LaunchPCRs. It is unproven when the log holds an entry
// that replay did not judge, or does not start a register with an anchor at
// its reset value; else since boot only when no register can be reset during
// a boot.
func launchCoverage(ev *HostEvidence) string {
	if !everyEntryReplayed(ev) {
		return LaunchCoverageUnproven
	}
	for _, index := range ev.LaunchPCRs {
		if !anchoredAtReset(ev, index) {
			return LaunchCoverageUnproven
		}
	}
	if resettableLaunchRegister(ev.LaunchPCRs) {
		return LaunchCoverageSinceReset
	}
	return LaunchCoverageSinceBoot
}

// everyEntryReplayed reports whether every entry of ev's log is on a register
// ev replays (ev.LaunchPCRs), in the quoted bank. An anchor counts as a launch
// does: it names a register whose history no quote vouches for, and its base
// may be a value launches the log leaves out had already extended.
func everyEntryReplayed(ev *HostEvidence) bool {
	return !slices.ContainsFunc(ev.LaunchLog, func(e MeasurementLogEntry) bool {
		return e.Bank != ev.PCRBank ||
			!slices.ContainsFunc(ev.LaunchPCRs, func(index uint32) bool { return int(index) == e.PCR })
	})
}

// anchoredAtReset reports whether the first entry of ev's log on register
// index in the quoted bank is an anchor holding the register's reset value.
// ReplayMeasurementLog refuses an anchor at another value but replays a log
// that starts with a launch, which states no reset.
func anchoredAtReset(ev *HostEvidence, index uint32) bool {
	first := slices.IndexFunc(ev.LaunchLog, func(e MeasurementLogEntry) bool {
		return e.PCR == int(index) && e.Bank == ev.PCRBank
	})
	return first >= 0 && ev.LaunchLog[first].Kind == MeasurementLogAnchor && atResetValue(ev.LaunchLog[first].Base)
}

// isZeroDigest reports whether b is a non-empty register value of all zero
// bytes: the reset value of a PCR.
func isZeroDigest(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
