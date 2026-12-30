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

// Package keypolicy persists the management state of a key that its backend
// does not hold: its status, mutable metadata, access policy, rotation
// policy, AEAD usage limits and usage counters. One Record per key is stored
// through a go-qrdb DAO.
//
// A key policy narrows what RBAC already grants and never widens it: the
// service authorizes every request by permission first and consults the
// record only after that. A key with no record has no policy, so it falls
// back to RBAC alone.
package keypolicy

import (
	"maps"
	"math/bits"
	"slices"
	"time"
)

// Status is the key-level lifecycle state a record holds.
type Status string

const (
	// StatusEnabled is a usable key. A record with an empty Status is
	// enabled too.
	StatusEnabled Status = "enabled"

	// StatusDisabled is a key refused every operation but Verify until enabled.
	StatusDisabled Status = "disabled"

	// StatusRevoked is a key refused for every operation for good.
	// Revocation is terminal.
	StatusRevoked Status = "revoked"

	// StatusPendingDeletion is a key refused for every operation until its
	// deletion date, when the host purges it, unless the deletion is cancelled.
	StatusPendingDeletion Status = "pending_deletion"
)

const (
	// DefaultDeletionWindow is the deletion window used when none is given.
	DefaultDeletionWindow = 30 * 24 * time.Hour

	// MinDeletionWindow is the shortest deletion window accepted.
	MinDeletionWindow = 7 * 24 * time.Hour
)

// Operation names a cryptographic use of a key a policy can allow.
type Operation string

const (
	OpEncrypt     Operation = "encrypt"
	OpDecrypt     Operation = "decrypt"
	OpSign        Operation = "sign"
	OpVerify      Operation = "verify"
	OpWrapKey     Operation = "wrap_key"
	OpDeriveKey   Operation = "derive_key"
	OpGenerateMAC Operation = "generate_mac"
	OpVerifyMAC   Operation = "verify_mac"

	// OpUnwrapKey is the inverse of OpWrapKey. A policy does not name it:
	// the wrap_key usage allows both directions, so it is checked as
	// OpWrapKey, and like decryption it does not count toward the safety
	// limits.
	OpUnwrapKey Operation = "unwrap_key"

	// OpExportKey releases a key's material from its keystore: export,
	// copy to another backend, or wrapping the key under another. A policy
	// cannot name it, because an exported key escapes every restriction
	// the policy places on it, so a key whose policy restricts its
	// operations is never exported. It does not count toward the safety
	// limits.
	OpExportKey Operation = "export_key"
)

// validOperations is the set of Operation values a policy may name.
var validOperations = map[Operation]bool{
	OpEncrypt: true, OpDecrypt: true, OpSign: true, OpVerify: true,
	OpWrapKey: true, OpDeriveKey: true, OpGenerateMAC: true, OpVerifyMAC: true,
}

// Valid reports whether op is an Operation a policy may name.
func (op Operation) Valid() bool { return validOperations[op] }

// permission returns the Operation a policy names to allow op.
func (op Operation) permission() Operation {
	if op == OpUnwrapKey {
		return OpWrapKey
	}
	return op
}

const (
	// DefaultWarningPercent is the usage percentage at which a key with
	// usage limits but no warning threshold of its own is reported.
	DefaultWarningPercent = 80

	// CriticalPercent is the usage percentage at which a key is reported
	// critical.
	CriticalPercent = 95

	// MaxGCMInvocations is the most authenticated-encryption invocations
	// one AES-GCM key may perform with random 96-bit IVs: NIST SP 800-38D
	// §8.3 bounds the probability of an IV collision by capping them at
	// 2^32.
	MaxGCMInvocations = 1 << 32
)

// Safety levels a usage report carries.
const (
	LevelWarning  = "warning"
	LevelCritical = "critical"
	LevelExceeded = "exceeded"
)

// Policy is a key's access policy. Every condition narrows: an empty list
// or a zero value imposes nothing.
type Policy struct {
	Version           uint64      `json:"version"`
	AllowedOperations []Operation `json:"allowed_operations,omitempty"`
	AllowedPrincipals []string    `json:"allowed_principals,omitempty"`
	DeniedPrincipals  []string    `json:"denied_principals,omitempty"`
	ExpiresAt         int64       `json:"expires_at,omitempty"`
	RotationRequired  bool        `json:"rotation_required,omitempty"`
	MaxUsageCount     uint64      `json:"max_usage_count,omitempty"`
	// UsesBase is the key's Usage.Uses when a usage count was first
	// limited: MaxUsageCount counts the uses after it, so uses the record
	// counted only for reporting, under no limit, consume no allowance.
	UsesBase  uint64 `json:"uses_base,omitempty"`
	UpdatedAt int64  `json:"updated_at"`

	// Release is the attestation a workload must present for the key to
	// be released to it; nil means the key is never released.
	Release *ReleaseCondition `json:"release,omitempty"`
}

// Rotation is a key's automatic rotation policy.
type Rotation struct {
	Enabled         bool  `json:"enabled"`
	IntervalSeconds int64 `json:"interval_seconds"`
	NextRotation    int64 `json:"next_rotation"`
	RetainVersions  int32 `json:"retain_versions,omitempty"`
	AutoRotate      bool  `json:"auto_rotate,omitempty"`

	// SkippedUntil is when the rotation scheduler judges again a due key
	// it skipped (pinned or certified), 0 when it skipped none. It only
	// delays the scheduler's retry: NextRotation, the deadline that
	// rotation_required enforces, stays where it was, so a skipped key
	// that must be rotated stays refused until it is. A rotation clears it.
	SkippedUntil int64 `json:"skipped_until,omitempty"`

	// Deadline is the next rotation time the schedule had set when a use
	// crossed the key's rotate-on-limit threshold and marked it due
	// (NextRotation now), 0 when no use did. It stays the deadline that
	// rotation_required enforces, so a key marked due by use is not refused,
	// decrypt included, before the scheduler's next tick. A rotation clears
	// it.
	Deadline int64 `json:"deadline,omitempty"`

	// ScheduledVersion is the key version NextRotation was set for: the
	// current version when the policy was installed, or the version whose
	// rotation last moved it on. A rotation's reconciliation moves the
	// schedule on only for a version past it, so a policy installed after
	// a rotation whose bookkeeping had nothing to do keeps its own first
	// due date. 0 (a record stored before it) lets any reconciliation move
	// it on.
	ScheduledVersion uint32 `json:"scheduled_version,omitempty"`
}

// RequiredBy is the time after which rotation_required refuses the key:
// the schedule's deadline, not the earlier time a use marked it due.
func (r *Rotation) RequiredBy() int64 {
	if r.Deadline > 0 {
		return r.Deadline
	}
	return r.NextRotation
}

// Safety is a key's AEAD usage limits. Each limit is off at zero; at least
// one is set.
//
// The limits bound the uses of one AEAD key: NIST SP 800-38D §8.3 caps the
// invocations of AES-GCM's authenticated encryption function under one key,
// and RFC 8439 §4 notes that ChaCha20-Poly1305 is safe for at most 2^64
// messages under one key but that a deployment should rotate far sooner.
type Safety struct {
	MaxOperations  uint64 `json:"max_operations,omitempty"`
	MaxBytes       uint64 `json:"max_bytes,omitempty"`
	WarningPercent int32  `json:"warning_percent"`

	// RotateAtPercent is the usage percentage at which a key the rotation
	// scheduler rotates (Rotation.AutoRotate) is marked due, so it rotates
	// because of use and not only because of time; 0 is CriticalPercent.
	RotateAtPercent int32 `json:"rotate_at_percent,omitempty"`
}

// RotateThreshold is the usage percentage at which s marks its key due for
// rotation: RotateAtPercent, or CriticalPercent when it is 0.
func (s *Safety) RotateThreshold() float64 {
	return float64(s.rotatePercent())
}

// Usage counts a key's uses since its record began tracking them. Uses
// counts every operation; Operations and Bytes count authenticated
// encryptions and their plaintext under one version's material (see
// Material), the quantities Safety limits.
type Usage struct {
	Uses       uint64 `json:"uses,omitempty"`
	Operations uint64 `json:"operations,omitempty"`
	Bytes      uint64 `json:"bytes,omitempty"`

	// Version is the key version whose material Operations and Bytes count.
	Version uint32 `json:"version,omitempty"`

	// OperationsBase and BytesBase are Operations and Bytes when the
	// safety limit was set: the limit counts the use after them, while
	// Operations and Bytes keep the version's whole history.
	OperationsBase uint64 `json:"operations_base,omitempty"`
	BytesBase      uint64 `json:"bytes_base,omitempty"`
}

// SafetyOperations returns the operations counted against the safety limit.
func (u Usage) SafetyOperations() uint64 {
	if u.Operations < u.OperationsBase {
		return 0
	}
	return u.Operations - u.OperationsBase
}

// SafetyBytes returns the bytes counted against the safety limit.
func (u Usage) SafetyBytes() uint64 {
	if u.Bytes < u.BytesBase {
		return 0
	}
	return u.Bytes - u.BytesBase
}

// RestartSafety starts the safety limit's count from the use so far.
func (u *Usage) RestartSafety() {
	u.OperationsBase, u.BytesBase = u.Operations, u.Bytes
}

// Record is the management state of one key.
type Record struct {
	KeyID        string            `json:"key_id"`
	Backend      string            `json:"backend"`
	DisplayName  string            `json:"display_name,omitempty"`
	Description  string            `json:"description,omitempty"`
	Tags         map[string]string `json:"tags,omitempty"`
	Status       Status            `json:"status,omitempty"`
	RevokeReason string            `json:"revoke_reason,omitempty"`
	DeletionDate int64             `json:"deletion_date,omitempty"`
	PriorStatus  Status            `json:"prior_status,omitempty"`
	Owner        string            `json:"owner,omitempty"`
	// DeletionProtection refuses deletion of the key, immediate or
	// scheduled, until it is cleared.
	DeletionProtection bool `json:"deletion_protection,omitempty"`
	// Deleting is the claim a deletion writes, by compare-and-swap, once
	// it has checked DeletionProtection and before the key material goes;
	// a metadata update refuses a record carrying a live one, in any
	// instance. DeletingOwner names the deletion holding it, so only that
	// deletion releases it or removes the record; DeletingSince lets a claim
	// whose deletion died be recovered (DeletionClaimLive); DeletingVersion
	// is the one version a retirement deletes, or 0 for the whole key.
	Deleting        bool   `json:"deleting,omitempty"`
	DeletingOwner   string `json:"deleting_owner,omitempty"`
	DeletingSince   int64  `json:"deleting_since,omitempty"`
	DeletingVersion uint32 `json:"deleting_version,omitempty"`

	CreatedAt  int64     `json:"created_at"`
	UpdatedAt  int64     `json:"updated_at"`
	LastUsedAt int64     `json:"last_used_at,omitempty"`
	Policy     *Policy   `json:"policy,omitempty"`
	Rotation   *Rotation `json:"rotation,omitempty"`
	Safety     *Safety   `json:"safety,omitempty"`
	Usage      Usage     `json:"usage"`

	// OperationCounts counts each operation across all key versions.
	OperationCounts map[Operation]uint64 `json:"operation_counts,omitempty"`
}

// Implicit returns the record of a key that has none stored: enabled, with
// no policy and no limits.
func Implicit(keyID, backend string) *Record {
	return &Record{KeyID: keyID, Backend: backend}
}

// EffectiveStatus returns the record's status, StatusEnabled when unset.
func (r *Record) EffectiveStatus() Status {
	if r.Status == "" {
		return StatusEnabled
	}
	return r.Status
}

// ScheduleDeletion marks the key pending deletion at now plus window; a zero
// window is DefaultDeletionWindow and one under MinDeletionWindow is refused.
func (r *Record) ScheduleDeletion(window time.Duration, now time.Time) error {
	if window == 0 {
		window = DefaultDeletionWindow
	}
	if window < MinDeletionWindow {
		return ErrDeletionWindowTooShort
	}
	if r.EffectiveStatus() == StatusPendingDeletion {
		return ErrDeletionPending
	}
	r.PriorStatus = r.EffectiveStatus()
	r.Status = StatusPendingDeletion
	r.DeletionDate = now.Add(window).Unix()
	r.UpdatedAt = now.Unix()
	return nil
}

// CancelDeletion returns a key pending deletion to the state it had when
// deletion was scheduled; a record without that state returns to disabled.
func (r *Record) CancelDeletion(now time.Time) error {
	if r.EffectiveStatus() != StatusPendingDeletion {
		return ErrNotPendingDeletion
	}
	switch r.PriorStatus {
	case StatusEnabled, StatusDisabled, StatusRevoked:
		r.Status = r.PriorStatus
	default:
		r.Status = StatusDisabled
	}
	r.PriorStatus = ""
	r.DeletionDate = 0
	r.UpdatedAt = now.Unix()
	return nil
}

// PurgeDue reports whether the key is pending deletion and its deletion date has passed.
func (r *Record) PurgeDue(now time.Time) bool {
	return r.EffectiveStatus() == StatusPendingDeletion && now.Unix() >= r.DeletionDate
}

// Tracks reports whether the record counts the key's uses: only a key with
// usage limits or a usage-count policy needs its uses written back.
func (r *Record) Tracks() bool {
	return r.Safety != nil || (r.Policy != nil && r.Policy.MaxUsageCount > 0)
}

// Empty reports whether the record holds nothing worth storing, so that
// deleting its last policy can delete the record too. Usage history is kept.
func (r *Record) Empty() bool {
	return r.Status == "" && r.DisplayName == "" && r.Description == "" && len(r.Tags) == 0 &&
		r.Policy == nil && r.Rotation == nil && r.Safety == nil &&
		r.Usage.Uses == 0 && len(r.OperationCounts) == 0 && !r.DeletionProtection && !r.Deleting
}

// Clone returns a copy of r that shares no map, slice or pointer with it, so
// a change to either leaves the other as it was.
func (r *Record) Clone() *Record {
	c := *r
	c.Tags = maps.Clone(r.Tags)
	c.OperationCounts = maps.Clone(r.OperationCounts)
	if r.Policy != nil {
		p := *r.Policy
		p.AllowedOperations = slices.Clone(p.AllowedOperations)
		p.AllowedPrincipals = slices.Clone(p.AllowedPrincipals)
		p.DeniedPrincipals = slices.Clone(p.DeniedPrincipals)
		p.Release = cloneRelease(p.Release)
		c.Policy = &p
	}
	if r.Rotation != nil {
		rot := *r.Rotation
		c.Rotation = &rot
	}
	if r.Safety != nil {
		s := *r.Safety
		c.Safety = &s
	}
	return &c
}

// cloneRelease returns a deep copy of rc, nil for nil: its lists and each
// launch measurement's digest are copied, so the copy shares nothing with rc.
func cloneRelease(rc *ReleaseCondition) *ReleaseCondition {
	if rc == nil {
		return nil
	}
	c := *rc
	c.PlatformClasses = slices.Clone(rc.PlatformClasses)
	c.ReferenceValues = slices.Clone(rc.ReferenceValues)
	c.VTPMBoundaries = slices.Clone(rc.VTPMBoundaries)
	c.legacyLaunch = slices.Clone(rc.legacyLaunch)
	c.stored = slices.Clone(rc.stored)
	if rc.LaunchMeasurements != nil {
		c.LaunchMeasurements = make([][]byte, len(rc.LaunchMeasurements))
		for i, d := range rc.LaunchMeasurements {
			c.LaunchMeasurements[i] = slices.Clone(d)
		}
	}
	if rc.MinTCB != nil {
		c.MinTCB = make(map[string]TCB, len(rc.MinTCB))
		for class, floor := range rc.MinTCB {
			c.MinTCB[class] = maps.Clone(floor)
		}
	}
	return &c
}

// DeletionClaimLive reports whether r carries a deletion claim taken less
// than ttl before now. A claim older than that belongs to a deletion that
// died (the process stopped, or its release failed): it no longer refuses
// metadata updates, so an operator can revoke or protect the surviving key,
// and another deletion may take it over.
func (r *Record) DeletionClaimLive(now time.Time, ttl time.Duration) bool {
	return r.Deleting && now.Sub(time.Unix(r.DeletingSince, 0)) < ttl
}

// ClearDeletionClaim removes r's deletion claim.
func (r *Record) ClearDeletionClaim() {
	r.Deleting, r.DeletingOwner, r.DeletingSince, r.DeletingVersion = false, "", 0, 0
}

// Check returns why the record refuses op by principal at now, or nil. A
// key that is not enabled is refused first, then each policy condition is
// checked, then an authenticated encryption of n bytes is checked against
// the usage limits.
func (r *Record) Check(principal string, op Operation, n uint64, now time.Time) error {
	return r.CheckMetered(principal, op, CountsTowardSafety(op), n, now)
}

// CheckMetered is Check for a use whose mechanism the caller knows: the
// safety limit applies only when metered, an AEAD invocation of the key.
func (r *Record) CheckMetered(principal string, op Operation, metered bool, n uint64, now time.Time) error {
	if status := r.EffectiveStatus(); status != StatusEnabled && (status != StatusDisabled || op != OpVerify) {
		return &KeyUnavailableError{KeyID: r.KeyID, Status: status}
	}
	if r.Policy != nil {
		if reason := r.policyRefusal(principal, op, now); reason != "" {
			return &PolicyDeniedError{KeyID: r.KeyID, Operation: op, Reason: reason}
		}
	}
	if metered {
		return r.CheckSafety(n)
	}
	return nil
}

// CheckSafety reports whether one more AEAD invocation over n bytes stays
// within the key's safety limits.
func (r *Record) CheckSafety(n uint64) error {
	if r.Safety == nil {
		return nil
	}
	ops, bytes := r.Usage.SafetyOperations(), r.Usage.SafetyBytes()
	if r.Safety.MaxOperations > 0 && ops >= r.Safety.MaxOperations {
		return &SafetyLimitError{KeyID: r.KeyID, Limit: "operations"}
	}
	if r.Safety.MaxBytes > 0 && (bytes >= r.Safety.MaxBytes || n > r.Safety.MaxBytes-bytes) {
		return &SafetyLimitError{KeyID: r.KeyID, Limit: "bytes"}
	}
	return nil
}

// ChargeSafety records one AEAD invocation over n bytes against a use that
// was already counted (UseMetered with metered false): it moves only the
// safety counters.
func (r *Record) ChargeSafety(n uint64) {
	r.Usage.Operations++
	r.Usage.Bytes += n
}

// policyRefusal returns the policy condition refusing op by principal at
// now, or "".
func (r *Record) policyRefusal(principal string, op Operation, now time.Time) string {
	p := r.Policy
	switch {
	case p.ExpiresAt > 0 && now.Unix() >= p.ExpiresAt:
		return "the policy has expired"
	case slices.Contains(p.DeniedPrincipals, principal):
		return "the principal is denied"
	case len(p.AllowedPrincipals) > 0 && !slices.Contains(p.AllowedPrincipals, principal):
		return "the principal is not allowed"
	case len(p.AllowedOperations) > 0 && !slices.Contains(p.AllowedOperations, op.permission()):
		return "the operation is not allowed"
	case p.MaxUsageCount > 0 && r.Usage.Uses-min(p.UsesBase, r.Usage.Uses) >= p.MaxUsageCount:
		return "the usage count is exhausted"
	case p.RotationRequired && r.Rotation != nil && r.Rotation.RequiredBy() > 0 && now.Unix() >= r.Rotation.RequiredBy():
		return "the key is overdue for rotation"
	}
	return ""
}

// Use records one use of the key for op over n bytes at now.
func (r *Record) Use(op Operation, n uint64, now time.Time) {
	r.UseMetered(op, CountsTowardSafety(op), n, now)
}

// UseMetered is Use for a use whose mechanism the caller knows: only a
// metered use, an AEAD invocation, counts toward the safety counters.
func (r *Record) UseMetered(op Operation, metered bool, n uint64, now time.Time) {
	r.Usage.Uses++
	if r.OperationCounts == nil {
		r.OperationCounts = make(map[Operation]uint64)
	}
	r.OperationCounts[op]++
	if metered {
		r.Usage.Operations++
		r.Usage.Bytes += n
	}
	r.LastUsedAt = max(r.LastUsedAt, now.Unix())
}

// Material points the safety counters at version v of the key's material and
// reports whether they count it. Operations and Bytes belong to one version:
// a newer version starts them from zero, and an older version, whose
// counters a rotation has already dropped, is refused (false). Versions only
// grow (keyversion.Record.AddCurrent), so counters made for a version are
// never zeroed while that version can still be counted.
func (r *Record) Material(v uint32) bool {
	switch {
	case v > r.Usage.Version:
		r.Usage = Usage{Uses: r.Usage.Uses, Version: v}
	case v < r.Usage.Version:
		return false
	}
	return true
}

// CountsTowardSafety reports whether op invokes the authenticated
// encryption function the usage limits bound: encrypting and wrapping do,
// decrypting does not (NIST SP 800-38D §8.3 counts invocations of the
// authenticated encryption function).
func CountsTowardSafety(op Operation) bool {
	return op == OpEncrypt || op == OpWrapKey
}

// UsagePercent returns how much of its tightest limit the key has used, in
// percent. It is zero for a record without limits.
func (r *Record) UsagePercent() float64 {
	if r.Safety == nil {
		return 0
	}
	var percent float64
	if r.Safety.MaxOperations > 0 {
		percent = max(percent, float64(r.Usage.SafetyOperations())/float64(r.Safety.MaxOperations)*100)
	}
	if r.Safety.MaxBytes > 0 {
		percent = max(percent, float64(r.Usage.SafetyBytes())/float64(r.Safety.MaxBytes)*100)
	}
	return percent
}

// Level returns the record's safety level: LevelExceeded at or past a limit,
// LevelCritical from CriticalPercent, LevelWarning from its warning
// threshold, and "" below it.
func (r *Record) Level() string {
	if r.Safety == nil {
		return ""
	}
	return levels[r.levelOf(r.Usage)]
}

// levels names the safety levels by rank: none, warning, critical, exceeded.
var levels = [...]string{"", LevelWarning, LevelCritical, LevelExceeded}

// levelOf is the rank in levels of r's key with usage u.
func (r *Record) levelOf(u Usage) int {
	switch {
	case r.reached(u, 100):
		return 3
	case r.reached(u, CriticalPercent):
		return 2
	case r.reached(u, r.Safety.warningPercent()):
		return 1
	}
	return 0
}

// reached reports whether usage u has reached percent of any of r's usage
// limits. It compares counts exactly, used*100 >= limit*percent in 128 bits,
// so a key reaches a whole percentage at the use that reaches it, which a
// floating-point ratio can miss by one use.
func (r *Record) reached(u Usage, percent uint64) bool {
	return reachedPercent(u.SafetyOperations(), r.Safety.MaxOperations, percent) ||
		reachedPercent(u.SafetyBytes(), r.Safety.MaxBytes, percent)
}

// reachedPercent reports whether used has reached percent of limit; a zero
// limit is off and is never reached.
func reachedPercent(used, limit, percent uint64) bool {
	if limit == 0 {
		return false
	}
	uh, ul := bits.Mul64(used, 100)
	lh, ll := bits.Mul64(limit, percent)
	return uh > lh || (uh == lh && ul >= ll)
}

// warningPercent is the usage percentage of s's warning level:
// WarningPercent, or DefaultWarningPercent when it is 0.
func (s *Safety) warningPercent() uint64 {
	if s.WarningPercent > 0 {
		return uint64(s.WarningPercent)
	}
	return DefaultWarningPercent
}

// rotatePercent is the usage percentage at which s marks its key due for
// rotation: RotateAtPercent, or CriticalPercent when it is 0.
func (s *Safety) rotatePercent() uint64 {
	if s.RotateAtPercent > 0 {
		return uint64(s.RotateAtPercent)
	}
	return CriticalPercent
}

// SafetyCrossing is what the counted uses of one guarded write did to a
// key's safety level and rotation schedule (Record.Crossed).
type SafetyCrossing struct {
	// Level lists each safety level the uses raised the key to, in rising
	// order, empty when they raised none: one batch of uses may pass more
	// than one.
	Level []string

	// RotationDue reports that the uses crossed the key's rotate-on-limit
	// threshold and marked it due.
	RotationDue bool
}

// Crossed judges the counted uses that moved r's usage from before (Usage
// read before them) to where it is now, at now. When they cross the
// rotate-on-limit threshold of a key the rotation scheduler rotates, it
// marks the key due: NextRotation is now, and the schedule's own deadline
// is kept for rotation_required (Rotation.Deadline). A key already due is
// left as it is, and only the use that crosses the threshold marks it, so a
// key is marked once. It also reports every safety level the uses raised
// the key to, a warning only once its own threshold is reached. Both compare
// counts exactly. The caller writes r in the same
// guarded write that counts the uses.
func (r *Record) Crossed(before Usage, now time.Time) SafetyCrossing {
	var c SafetyCrossing
	if r.Safety == nil {
		return c
	}
	for rank := r.levelOf(before) + 1; rank <= r.levelOf(r.Usage); rank++ {
		// A warning threshold may lie above the critical one, so a use can
		// pass the warning rank without reaching its percentage.
		if levels[rank] == LevelWarning && !r.reached(r.Usage, r.Safety.warningPercent()) {
			continue
		}
		c.Level = append(c.Level, levels[rank])
	}
	rot := r.Rotation
	threshold := r.Safety.rotatePercent()
	if rot == nil || !rot.Enabled || !rot.AutoRotate || r.reached(before, threshold) || !r.reached(r.Usage, threshold) {
		return c
	}
	if rot.NextRotation > 0 && rot.NextRotation <= now.Unix() {
		return c
	}
	if rot.Deadline == 0 {
		rot.Deadline = rot.NextRotation
	}
	rot.NextRotation = now.Unix()
	c.RotationDue = true
	return c
}
