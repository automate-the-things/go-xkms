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

package devicereg

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/internal/devicepolicykey"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// PolicyAlgorithmEd25519 is the signature algorithm of a device-share policy
// statement, named as crypto-agility names it (types.SigEd25519). It is the
// default and, today, the only algorithm a statement may name.
const PolicyAlgorithmEd25519 = string(types.SigEd25519)

const (
	// policyEntityType is the qrdb entity type of a stored policy.
	policyEntityType = "device_share_policies"

	// policyFeature is the scope feature a policy's key is prefixed with.
	policyFeature = "device-share-policy"

	// policyRecordName is the one record name of a tenant's policy.
	policyRecordName = "current"

	// policyKeyEntityType is the qrdb entity type of a policy key's
	// provisioning record.
	policyKeyEntityType = "device_share_policy_keys"

	// policyKeyRecordName is the one record name of a tenant's policy key
	// provisioning record.
	policyKeyRecordName = "key"

	// maxPolicyEntries bounds the applications and the pinned digests of a
	// policy, each.
	maxPolicyEntries = 256

	// maxApplicationLen bounds one application identifier.
	maxApplicationLen = 255

	// pinnedDigestLen is the length of a pinned digest: lowercase hex of a
	// SHA-256 digest.
	pinnedDigestLen = 64

	// policyPhaseAttempt and policyPhaseCommit are the phases of a policy
	// write that are audited: before the store, and once it committed.
	policyPhaseAttempt = "attempt"
	policyPhaseCommit  = "commit"

	// policyCommitLease is how long a writer has to deliver a commit event
	// before another writer may take it over.
	policyCommitLease = time.Minute

	// policyFinishTimeout bounds the write that ends a delivery. The delivery
	// itself ends that long before its lease, so the write falls within it.
	policyFinishTimeout = 10 * time.Second
)

// Policy is a tenant's device-share policy: what a host allows a phone that
// shares one of the tenant's paired devices.
type Policy struct {
	// AllowUnverifiedPhone allows a phone whose attestation cannot be
	// verified to pair.
	AllowUnverifiedPhone bool `json:"allow_unverified_phone"`
	// Applications are the application identifiers accepted, in ascending
	// order, each once.
	Applications []string `json:"applications"`
	// PinnedDigests are the pinned application signing digests accepted:
	// lowercase hex SHA-256, in ascending order, each once.
	PinnedDigests []string `json:"pinned_digests"`
	// AllowUnpinnedSignatures accepts an application signature whose digest
	// is not pinned.
	AllowUnpinnedSignatures bool `json:"allow_unpinned_signatures"`
	// AllowSecretExport allows a secret to be exported to a phone.
	AllowSecretExport bool `json:"allow_secret_export"`
}

// Normalize validates p and returns a copy with its lists sorted. It refuses
// an empty or overlong application, a digest that is not lowercase hex
// SHA-256, a duplicate entry and more than maxPolicyEntries of either list.
func (p *Policy) Normalize() (*Policy, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: no policy", ErrInvalidPolicy)
	}
	out := *p
	out.Applications = slices.Clone(p.Applications)
	out.PinnedDigests = slices.Clone(p.PinnedDigests)
	if out.Applications == nil {
		out.Applications = []string{}
	}
	if out.PinnedDigests == nil {
		out.PinnedDigests = []string{}
	}
	if len(out.Applications) > maxPolicyEntries || len(out.PinnedDigests) > maxPolicyEntries {
		return nil, fmt.Errorf("%w: more than %d applications or pinned digests", ErrInvalidPolicy, maxPolicyEntries)
	}
	for _, app := range out.Applications {
		if app == "" || len(app) > maxApplicationLen {
			return nil, fmt.Errorf("%w: application %q is empty or longer than %d bytes", ErrInvalidPolicy, app, maxApplicationLen)
		}
	}
	for _, digest := range out.PinnedDigests {
		if !isLowerHex(digest, pinnedDigestLen) {
			return nil, fmt.Errorf("%w: pinned digest %q is not lowercase hex SHA-256", ErrInvalidPolicy, digest)
		}
	}
	slices.Sort(out.Applications)
	slices.Sort(out.PinnedDigests)
	if len(slices.Compact(slices.Clone(out.Applications))) != len(out.Applications) ||
		len(slices.Compact(slices.Clone(out.PinnedDigests))) != len(out.PinnedDigests) {
		return nil, fmt.Errorf("%w: a duplicate application or pinned digest", ErrInvalidPolicy)
	}
	return &out, nil
}

// isLowerHex reports whether s is n lowercase hex digits.
func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Statement is what a policy signature covers: the tenant, a serial that
// only rises, the issue time, the signature algorithm's name and the policy.
type Statement struct {
	Tenant    string    `json:"tenant"`
	Serial    uint64    `json:"serial"`
	IssuedAt  time.Time `json:"issued_at"`
	Algorithm string    `json:"algorithm"`
	Policy    Policy    `json:"policy"`
}

// Encode returns the bytes a signature over st covers.
func (st *Statement) Encode() ([]byte, error) {
	if st == nil || st.Tenant == "" || st.Serial == 0 || st.IssuedAt.IsZero() || st.Algorithm == "" {
		return nil, fmt.Errorf("%w: a statement needs a tenant, a serial, an issue time and an algorithm", ErrInvalidPolicy)
	}
	return json.Marshal(st)
}

// DecodeStatement parses the signed bytes of a statement: one JSON value
// and nothing after it. Unknown fields, trailing data, a missing or null
// policy and a policy that does not validate (Policy.Normalize) are refused.
func DecodeStatement(data []byte) (*Statement, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var wire struct {
		Tenant    string    `json:"tenant"`
		Serial    uint64    `json:"serial"`
		IssuedAt  time.Time `json:"issued_at"`
		Algorithm string    `json:"algorithm"`
		Policy    *Policy   `json:"policy"`
	}
	if err := dec.Decode(&wire); err != nil {
		return nil, fmt.Errorf("%w: statement: %v", ErrInvalidPolicy, err)
	}
	// Exactly one value: anything after it but white space, a stray closing
	// delimiter included, is refused.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: statement: trailing data", ErrInvalidPolicy)
	}
	if wire.Tenant == "" || wire.Serial == 0 || wire.IssuedAt.IsZero() || wire.Algorithm == "" {
		return nil, fmt.Errorf("%w: statement: missing tenant, serial, issue time or algorithm", ErrInvalidPolicy)
	}
	if wire.Policy == nil {
		return nil, fmt.Errorf("%w: statement: missing or null policy", ErrInvalidPolicy)
	}
	policy, err := wire.Policy.Normalize()
	if err != nil {
		return nil, fmt.Errorf("statement: %w", err)
	}
	return &Statement{
		Tenant:    wire.Tenant,
		Serial:    wire.Serial,
		IssuedAt:  wire.IssuedAt,
		Algorithm: wire.Algorithm,
		Policy:    *policy,
	}, nil
}

// SignedPolicy is a policy statement as served: the exact bytes signed and
// the signature over them.
type SignedPolicy struct {
	// Statement is the exact bytes the signature covers (Statement.Encode).
	Statement []byte `json:"statement"`
	// Signature is the signature over Statement under the algorithm the
	// statement names.
	Signature []byte `json:"signature"`
}

// VerifyPolicy checks signed with the tenant's pinned policy key pub and
// returns its statement. It refuses a signature that does not verify, an
// algorithm outside allowed, the verifier's allowed set for signed documents
// (cryptoagility.UseSignedDocument; nil is the default set, Ed25519 alone),
// even when the signature would verify, an algorithm other than
// PolicyAlgorithmEd25519 or a key that is not an Ed25519 key, a statement of
// another tenant, and a serial lower than minSerial, the highest serial the
// host has accepted (ErrPolicyRollback).
func VerifyPolicy(pub crypto.PublicKey, signed *SignedPolicy, tenant string, minSerial uint64, allowed cryptoagility.Set) (*Statement, error) {
	if signed == nil || len(signed.Statement) == 0 || len(signed.Signature) == 0 {
		return nil, fmt.Errorf("%w: no signed statement", ErrPolicySignature)
	}
	st, err := DecodeStatement(signed.Statement)
	if err != nil {
		return nil, err
	}
	if allowed == nil {
		allowed = cryptoagility.NewSet(cryptoagility.Name(PolicyAlgorithmEd25519))
	}
	if !allowed.Contains(cryptoagility.Name(st.Algorithm)) {
		return nil, fmt.Errorf("%w: algorithm %q is outside the verifier's allowed set", ErrPolicySignature, st.Algorithm)
	}
	if st.Algorithm != PolicyAlgorithmEd25519 {
		return nil, fmt.Errorf("%w: algorithm %q", ErrPolicySignature, st.Algorithm)
	}
	key, ok := pub.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: the pinned key is not an Ed25519 key", ErrPolicySignature)
	}
	if !ed25519.Verify(key, signed.Statement, signed.Signature) {
		return nil, fmt.Errorf("%w: signature does not verify", ErrPolicySignature)
	}
	if st.Tenant != tenant {
		return nil, fmt.Errorf("%w: statement of tenant %q, want %q", ErrPolicySignature, st.Tenant, tenant)
	}
	if st.Serial < minSerial {
		return nil, fmt.Errorf("%w: serial %d below %d", ErrPolicyRollback, st.Serial, minSerial)
	}
	return st, nil
}

// policyEntity is a SignedPolicy as the qrdb DAO stores it, with the
// public key it was signed under (PKIX DER), the pin a host is handed.
type policyEntity struct {
	ID            uint64        `json:"id"`
	Key           string        `json:"key"`
	Serial        uint64        `json:"serial"`
	Signed        SignedPolicy  `json:"signed"`
	PublicKey     []byte        `json:"public_key"`
	PendingCommit *policyCommit `json:"pending_commit,omitempty"`
}

// policyCommit is the audit event of a committed policy, stored with it until
// the sink accepts it. The event is the caller's encoding, delivered as it
// was stored: this package cannot name pkg/audit's type, whose imports lead
// back to the transports that serve a policy.
type policyCommit struct {
	Event json.RawMessage `json:"event"`
	// LeaseUntil is when the writer delivering the event loses its claim on
	// it; zero when no writer has one.
	LeaseUntil time.Time `json:"lease_until,omitzero"`
}

// PolicyKey is a tenant's policy key provisioning record: the key the node
// provisioned to sign the tenant's policies. Policy writes are signed with
// this key only.
type PolicyKey struct {
	// Backend is the name of the backend the key was created in.
	Backend string `json:"backend"`
	// KeyID is the key's ID in the tenant's view of Backend.
	KeyID string `json:"key_id"`
	// PublicKey is the key's public key, PKIX DER.
	PublicKey []byte `json:"public_key"`
}

// ed25519Key parses k's public key, which must be an Ed25519 key.
func (k *PolicyKey) ed25519Key() (ed25519.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(k.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("%w: policy key: %v", ErrInvalidPolicy, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: policy key is not an Ed25519 key", ErrInvalidPolicy)
	}
	return pub, nil
}

// policyKeyEntity is a PolicyKey as the qrdb DAO stores it.
type policyKeyEntity struct {
	ID     uint64    `json:"id"`
	Key    string    `json:"key"`
	Record PolicyKey `json:"record"`
}

// EntityID implements the qrdb entity interface.
func (e *policyKeyEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb entity interface.
func (e *policyKeyEntity) SetEntityID(id uint64) { e.ID = id }

// policyKeyRecordKey is the natural key of tenant's policy key record.
func policyKeyRecordKey(tenant string) (string, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return "", err
	}
	return prefix + policyFeature + "/" + policyKeyRecordName, nil
}

// RecordPolicyKey records key as tenant's provisioned policy key. Only the
// service's provisioning path records one: a call without its grant is
// refused with ErrInvalidPolicy. The record is written once: a tenant
// that has one is refused with ErrPolicyConflict and the record is
// unchanged. A record without a backend, whose key ID is not the reserved
// policy key name, or whose public key is not an Ed25519 key, is refused
// with ErrInvalidPolicy.
func (r *Registry) RecordPolicyKey(ctx context.Context, grant devicepolicykey.Grant, tenant string, key *PolicyKey) error {
	if !grant.Granted() {
		return fmt.Errorf("%w: only the service's provisioning path records a policy key", ErrInvalidPolicy)
	}
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return err
	}
	if key == nil || key.Backend == "" || !devicepolicykey.IsKeyName(key.KeyID) {
		return fmt.Errorf("%w: a policy key record needs a backend and the reserved policy key name", ErrInvalidPolicy)
	}
	if _, err := key.ed25519Key(); err != nil {
		return err
	}
	won, err := r.policyKeys.SaveIfAbsent(ctx, &policyKeyEntity{
		Key:    natural,
		Record: PolicyKey{Backend: key.Backend, KeyID: key.KeyID, PublicKey: bytes.Clone(key.PublicKey)},
	})
	if err != nil {
		return &StoreError{Op: "record policy key", Err: err}
	}
	if !won {
		return ErrPolicyConflict
	}
	return nil
}

// ProvisionedPolicyKey returns tenant's policy key provisioning record, or
// ErrPolicyKeyNotProvisioned when the tenant has none.
func (r *Registry) ProvisionedPolicyKey(ctx context.Context, tenant string) (*PolicyKey, error) {
	natural, err := policyKeyRecordKey(tenant)
	if err != nil {
		return nil, err
	}
	stored, err := r.policyKeys.GetByNaturalKey(ctx, natural)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, ErrPolicyKeyNotProvisioned
	}
	if err != nil {
		return nil, &StoreError{Op: "get policy key", Err: err}
	}
	rec := stored.Record
	rec.PublicKey = bytes.Clone(rec.PublicKey)
	return &rec, nil
}

// CurrentPolicyKey returns the public key (PKIX DER) tenant's current
// policy was signed under, read from the committed policy: a tenant with no
// committed policy answers ErrPolicyNotFound, also when a key was
// provisioned for it.
func (r *Registry) CurrentPolicyKey(ctx context.Context, tenant string) ([]byte, error) {
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrPolicyNotFound
	}
	if len(stored.PublicKey) == 0 {
		return nil, &StoreError{Op: "get policy key", Err: errors.New("the stored policy names no key")}
	}
	return bytes.Clone(stored.PublicKey), nil
}

// EntityID implements the qrdb entity interface.
func (e *policyEntity) EntityID() uint64 { return e.ID }

// SetEntityID implements the qrdb entity interface.
func (e *policyEntity) SetEntityID(id uint64) { e.ID = id }

// policyKey is the natural key of tenant's policy.
func policyKey(tenant string) (string, error) {
	prefix, err := tenantPrefix(tenant)
	if err != nil {
		return "", err
	}
	return prefix + policyFeature + "/" + policyRecordName, nil
}

// CurrentPolicy returns tenant's current signed policy, or ErrPolicyNotFound
// when the tenant has none.
func (r *Registry) CurrentPolicy(ctx context.Context, tenant string) (*SignedPolicy, error) {
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrPolicyNotFound
	}
	return &SignedPolicy{
		Statement: bytes.Clone(stored.Signed.Statement),
		Signature: bytes.Clone(stored.Signed.Signature),
	}, nil
}

// ReplacePolicy replaces tenant's policy with the statement sign returns,
// signed with the tenant's provisioned policy key (RecordPolicyKey), whose
// public key is committed with it (CurrentPolicyKey). sign is given the
// serial of the current policy, 0 when there is none, and returns a statement
// of tenant with a higher serial, signed. The provisioned key is read after
// sign returned, so sign may provision it: a tenant that has none then is
// refused with ErrPolicyKeyNotProvisioned, a malformed one with
// ErrInvalidPolicy, and a statement whose signature does not verify under it
// with ErrPolicyKeyMismatch; none of them stores a policy. The write is one
// atomic conditional put against the policy read: a write that lost a race to
// another is refused with ErrPolicyConflict and stores nothing. A store
// without atomic writes is refused with a StoreError matching
// qrdbsdk.ErrKVAtomicWriteUnsupported.
//
// Each write is audited: newEvent returns the JSON audit event of a phase
// ("attempt" or "commit") of the write of st, whose signed bytes are
// statement, and emitAudit delivers one. Neither may be nil. The attempt is
// delivered before the store; the commit is stored with the policy and
// delivered after it. A commit event still pending is delivered, as its own
// writer encoded it, before another replacement calls sign, so it is delivered
// also when that replacement is then refused.
//
// While one write's commit event is being delivered, other writes of tenant
// are refused with ErrPolicyConflict. A node that stops during the delivery
// leaves them refused for up to 60 seconds after its store; the tenant's
// next replacement after that delivers the event left.
//
// An error matching ErrPolicyConflict means this write stored nothing. Once
// the policy is stored, the commit is delivered also when ctx is canceled; a
// delivery that fails, or that cannot be recorded as done, is returned as an
// error that says the policy is committed, and the next replacement delivers
// the event. That error matches every cause but ErrPolicyConflict, also when
// emitAudit answered it. An event can be delivered twice.
func (r *Registry) ReplacePolicy(
	ctx context.Context,
	tenant string,
	sign func(prevSerial uint64) (*SignedPolicy, error),
	newEvent func(st *Statement, statement []byte, phase string) ([]byte, error),
	emitAudit func(ctx context.Context, event []byte) error,
) (*SignedPolicy, error) {
	if newEvent == nil || emitAudit == nil {
		return nil, fmt.Errorf("%w: no audit for a policy write of tenant %q", ErrInvalidPolicy, tenant)
	}
	key, err := policyKey(tenant)
	if err != nil {
		return nil, err
	}
	stored, found, err := r.loadPolicy(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if found && stored.PendingCommit != nil {
		claimed, err := r.claimPolicyCommit(ctx, tenant, stored)
		if err != nil {
			return nil, err
		}
		finished, won, err := r.deliverPolicyCommit(ctx, tenant, claimed, emitAudit)
		if err != nil {
			return nil, err
		}
		if !won {
			return nil, fmt.Errorf("%w: finish audit commit for device-share policy of tenant %q serial %d", ErrPolicyConflict, tenant, stored.Serial)
		}
		stored = finished
	}
	var prev uint64
	if found {
		prev = stored.Serial
	}
	signed, err := sign(prev)
	if err != nil {
		return nil, err
	}
	if signed == nil {
		return nil, fmt.Errorf("%w: no signed statement", ErrInvalidPolicy)
	}
	st, err := DecodeStatement(signed.Statement)
	if err != nil {
		return nil, err
	}
	if st.Tenant != tenant || st.Serial <= prev {
		return nil, fmt.Errorf("%w: statement of tenant %q serial %d does not follow serial %d of %q", ErrInvalidPolicy, st.Tenant, st.Serial, prev, tenant)
	}
	// The key is read only now: a record that is missing or malformed refuses
	// this write, not the delivery of the event the write before left.
	provisioned, err := r.ProvisionedPolicyKey(ctx, tenant)
	if err != nil {
		return nil, err
	}
	pub, err := provisioned.ed25519Key()
	if err != nil {
		return nil, err
	}
	if _, err := VerifyPolicy(pub, signed, tenant, prev+1, nil); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPolicyKeyMismatch, err)
	}
	attempt, err := newEvent(st, signed.Statement, policyPhaseAttempt)
	if err != nil {
		return nil, fmt.Errorf("audit attempt for device-share policy of tenant %q serial %d: %w", tenant, st.Serial, err)
	}
	if err := emitAudit(ctx, attempt); err != nil {
		return nil, fmt.Errorf("audit attempt for device-share policy of tenant %q serial %d: %w", tenant, st.Serial, err)
	}
	commit, err := newEvent(st, signed.Statement, policyPhaseCommit)
	if err != nil {
		return nil, fmt.Errorf("audit commit for device-share policy of tenant %q serial %d: %w", tenant, st.Serial, err)
	}
	next := &policyEntity{
		Key:       key,
		Serial:    st.Serial,
		Signed:    SignedPolicy{Statement: bytes.Clone(signed.Statement), Signature: bytes.Clone(signed.Signature)},
		PublicKey: bytes.Clone(provisioned.PublicKey),
		// Stored already claimed, so no other writer delivers the event while
		// this one does.
		PendingCommit: &policyCommit{Event: commit, LeaseUntil: time.Now().Add(policyCommitLease)},
	}
	var won bool
	if !found {
		// SaveIfAbsent sets the ID it generates on next.
		won, err = r.policies.SaveIfAbsent(ctx, next)
	} else {
		next.ID = stored.ID
		won, err = r.policies.CompareAndSwap(ctx, stored, next)
	}
	if err != nil {
		return nil, &StoreError{Op: "replace policy", Err: err}
	}
	if !won {
		return nil, ErrPolicyConflict
	}
	// The policy is live. A claim lost to another writer means that writer
	// delivers the event too; it is no conflict of this write.
	if _, _, err := r.deliverPolicyCommit(ctx, tenant, next, emitAudit); err != nil {
		return nil, &policyCommittedError{tenant: tenant, serial: next.Serial, cause: err}
	}
	return &SignedPolicy{Statement: bytes.Clone(next.Signed.Statement), Signature: bytes.Clone(next.Signed.Signature)}, nil
}

// policyCommittedError reports that the audit of a stored policy failed. Its
// cause comes from the caller's emitter too, which may answer
// ErrPolicyConflict; that sentinel says that a write stored nothing, so it is
// named in the text and never matched. The type has no Unwrap for that
// reason: Is and As reach every other cause.
type policyCommittedError struct {
	tenant string
	serial uint64
	cause  error
}

// Error implements error.
func (e *policyCommittedError) Error() string {
	return fmt.Sprintf("device-share policy of tenant %q serial %d is committed, its audit failed: %v", e.tenant, e.serial, e.cause)
}

// Is reports whether target, ErrPolicyConflict excepted, is among the causes.
func (e *policyCommittedError) Is(target error) bool {
	return target != ErrPolicyConflict && errors.Is(e.cause, target)
}

// As finds the first cause that target can hold.
func (e *policyCommittedError) As(target any) bool { return errors.As(e.cause, target) }

// claimPolicyCommit takes over the pending commit event of stored, tenant's
// policy, and returns the policy as claimed. An event another writer still
// delivers, or claims first, is refused with ErrPolicyConflict. The lease is
// stored, so a writer that stops during its delivery blocks the others only
// until it ends.
func (r *Registry) claimPolicyCommit(ctx context.Context, tenant string, stored *policyEntity) (*policyEntity, error) {
	now := time.Now()
	if now.Before(stored.PendingCommit.LeaseUntil) {
		return nil, fmt.Errorf("%w: audit in progress for device-share policy of tenant %q serial %d", ErrPolicyConflict, tenant, stored.Serial)
	}
	claimed := *stored
	claimed.PendingCommit = &policyCommit{Event: stored.PendingCommit.Event, LeaseUntil: now.Add(policyCommitLease)}
	won, err := r.policies.CompareAndSwap(ctx, stored, &claimed)
	if err != nil {
		return nil, &StoreError{Op: fmt.Sprintf("claim audit commit for device-share policy of tenant %q serial %d", tenant, stored.Serial), Err: err}
	}
	if !won {
		return nil, fmt.Errorf("%w: claim audit commit for device-share policy of tenant %q serial %d", ErrPolicyConflict, tenant, stored.Serial)
	}
	return &claimed, nil
}

// deliverPolicyCommit delivers the commit event of claimed, tenant's policy
// under this writer's lease, and ends the claim: the event is removed, or,
// when emit fails, left for the next writer. It returns the policy as
// stored then, and false when another writer had taken the event over. Both
// steps outlive ctx, each within a deadline of its own.
func (r *Registry) deliverPolicyCommit(ctx context.Context, tenant string, claimed *policyEntity, emit func(context.Context, []byte) error) (*policyEntity, bool, error) {
	detached := context.WithoutCancel(ctx)
	deliveryCtx, cancelDelivery := context.WithDeadline(detached, claimed.PendingCommit.LeaseUntil.Add(-policyFinishTimeout))
	defer cancelDelivery()
	finished := *claimed
	finished.PendingCommit = nil
	emitErr := emit(deliveryCtx, bytes.Clone(claimed.PendingCommit.Event))
	if emitErr != nil {
		emitErr = fmt.Errorf("audit commit for device-share policy of tenant %q serial %d: %w", tenant, claimed.Serial, emitErr)
		finished.PendingCommit = &policyCommit{Event: claimed.PendingCommit.Event}
	}
	finishCtx, cancelFinish := context.WithTimeout(detached, policyFinishTimeout)
	defer cancelFinish()
	won, err := r.policies.CompareAndSwap(finishCtx, claimed, &finished)
	if err != nil {
		err = &StoreError{Op: fmt.Sprintf("finish audit commit for device-share policy of tenant %q serial %d", tenant, claimed.Serial), Err: err}
	}
	return &finished, won, errors.Join(emitErr, err)
}

// loadPolicy reads tenant's stored policy and reports whether there is one.
func (r *Registry) loadPolicy(ctx context.Context, tenant string) (*policyEntity, bool, error) {
	key, err := policyKey(tenant)
	if err != nil {
		return nil, false, err
	}
	stored, err := r.policies.GetByNaturalKey(ctx, key)
	if qrdbsdk.IsDAONotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, &StoreError{Op: "get policy", Err: err}
	}
	return stored, true, nil
}
