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

package xkms

import (
	"context"
	crand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ErrKeyPoliciesNotConfigured is returned by the key management operations
// that change a key's record when no key-policy store is wired
// (SetKeyPolicyStore). It matches ErrNotConfigured.
var ErrKeyPoliciesNotConfigured = fmt.Errorf("%w: key policy store", ErrNotConfigured)

// InvalidKeyPolicyError reports a key management request field the service
// cannot store: an unknown operation or status, a limit out of range.
type InvalidKeyPolicyError struct {
	Field  string
	Reason string
}

// Error implements the error interface.
func (e *InvalidKeyPolicyError) Error() string {
	return fmt.Sprintf("keystore: invalid %s: %s", e.Field, e.Reason)
}

// UnenforceablePolicyError reports a policy field the service cannot
// enforce: per-operation MFA, automatic rotation, automatic version
// retirement. The service refuses the policy rather than store one it would
// ignore.
type UnenforceablePolicyError struct {
	KeyID  string
	Field  string
	Reason string
}

// Error implements the error interface.
func (e *UnenforceablePolicyError) Error() string {
	return fmt.Sprintf("keystore: key %q: %s cannot be enforced: %s", e.KeyID, e.Field, e.Reason)
}

// KeyStatusTransitionError reports a status change the key's current status
// forbids: a revoked key stays revoked.
type KeyStatusTransitionError struct {
	KeyID string
	From  string
	To    string
}

// Error implements the error interface.
func (e *KeyStatusTransitionError) Error() string {
	return fmt.Sprintf("keystore: key %q cannot change from %s to %s", e.KeyID, e.From, e.To)
}

// KeyKindError reports a key management operation the key's kind does not
// support: the public key of a symmetric key, usage limits on a key that is
// not an AEAD key.
type KeyKindError struct {
	KeyID     string
	Operation string
	Reason    string
}

// Error implements the error interface.
func (e *KeyKindError) Error() string {
	return fmt.Sprintf("keystore: key %q does not support %s: %s", e.KeyID, e.Operation, e.Reason)
}

// BackendTestUnsupportedError reports a backend BackendTest cannot run a
// non-destructive round trip on.
type BackendTestUnsupportedError struct {
	Backend string
	Reason  string
}

// Error implements the error interface.
func (e *BackendTestUnsupportedError) Error() string {
	return fmt.Sprintf("keystore: backend %q cannot be tested: %s", e.Backend, e.Reason)
}

// SetKeyPolicyStore wires the store of key-policy records. Without one,
// every key is enabled with no policy and no usage limits, and the
// operations that change a record return ErrKeyPoliciesNotConfigured.
func (s *XKMSService) SetKeyPolicyStore(store *keypolicy.Store) { s.keyPolicies.store(store) }

// KeyPolicyStore returns the wired key-policy store, or nil.
func (s *XKMSService) KeyPolicyStore() *keypolicy.Store { return s.keyPolicies.load() }

// SafetyKey names the key a safety level callback reports.
type SafetyKey struct {
	Tenant  string
	Backend string
	KeyID   string
}

// SafetyLevelFunc is called when counted uses raise a key with usage limits
// to a safety level: keypolicy.LevelWarning, LevelCritical, or LevelExceeded
// once the limit is reached. It runs after the uses are recorded, outside
// the key's lock, on the goroutine of the operation; it must not block.
type SafetyLevelFunc func(key SafetyKey, level string)

// SetOnSafetyLevel sets the host's callback for a key reaching a safety
// level, for metrics and alerts; nil removes it. Each rise of a key's level
// is reported once, by the use that raised it.
func (s *XKMSService) SetOnSafetyLevel(fn SafetyLevelFunc) {
	if fn == nil {
		s.onSafetyLevel.Store(nil)
		return
	}
	s.onSafetyLevel.Store(&fn)
}

// reportSafetyLevel calls the host's safety level callback, if one is set,
// for a level the uses of k just raised it to.
func (s *XKMSService) reportSafetyLevel(k *versionedKey, level string) {
	fn := s.onSafetyLevel.Load()
	if fn == nil || level == "" {
		return
	}
	(*fn)(SafetyKey{Tenant: k.tenant, Backend: k.backendName, KeyID: k.keyID}, level)
}

// requirePolicyStore returns the key-policy store, or
// ErrKeyPoliciesNotConfigured.
func (s *XKMSService) requirePolicyStore() (*keypolicy.Store, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return nil, ErrKeyPoliciesNotConfigured
	}
	return store, nil
}

// ErrKeyDeletionProtected is the sentinel a KeyDeletionProtectedError matches.
var ErrKeyDeletionProtected = errors.New("keystore: key is protected from deletion")

// KeyDeletionProtectedError refuses the deletion, immediate or scheduled, of
// a key whose deletion protection is set.
type KeyDeletionProtectedError struct {
	KeyID string
}

func (e *KeyDeletionProtectedError) Error() string {
	return fmt.Sprintf("keystore: key %q is protected from deletion; clear its deletion protection first", e.KeyID)
}

// Is matches ErrKeyDeletionProtected.
func (e *KeyDeletionProtectedError) Is(target error) bool { return target == ErrKeyDeletionProtected }

// testHookBeforeKeyMaterialDelete, when set by a test, runs after a
// deletion passed its protection guard and before the key material goes.
var testHookBeforeKeyMaterialDelete func()

// ErrKeyDeletionInProgress refuses a metadata update or a rotation of a key a
// deletion has claimed.
var ErrKeyDeletionInProgress = errors.New("keystore: key is being deleted")

// refuseProtectedDeletion refuses to delete k while its policy record has
// deletion protection set, and otherwise claims the record for the deletion
// (keypolicy.Record.Deleting) under an owner of its own; version is the one
// version a retirement deletes, or 0 for the key. It runs before any backend
// call. A live claim of another deletion refuses this one.
func (s *XKMSService) refuseProtectedDeletion(ctx context.Context, k *versionedKey, version uint32) (*deletionClaim, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return &deletionClaim{}, nil
	}
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()

	// The check and the claim are one compare-and-swap against the record
	// read: protection another instance enables after the read fails the
	// swap, and an update after the swap sees the claim and is refused. The
	// claim names its owner: a second deletion is refused while it is live,
	// and only its owner releases it or removes the record.
	owner := crand.Text()
	for range maxPolicyChargeAttempts {
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return nil, err
		}
		now := time.Now()
		if err := deletionRefused(rec, now); err != nil {
			return nil, err
		}
		var expected *keypolicy.Record
		if found {
			expected = rec
		}
		claimed := rec.Clone()
		claimed.Deleting, claimed.DeletingOwner, claimed.DeletingSince, claimed.DeletingVersion = true, owner, now.Unix(), version
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, claimed)
		if err != nil {
			return nil, err
		}
		if swapped {
			return &deletionClaim{s: s, k: k, owner: owner}, nil
		}
	}
	return nil, &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// deletionRefused returns the reason the policy record rec refuses a deletion
// of its key at now: deletion protection, or the live claim of another
// deletion.
func deletionRefused(rec *keypolicy.Record, now time.Time) error {
	if rec.DeletionProtection {
		return &KeyDeletionProtectedError{KeyID: rec.KeyID}
	}
	if rec.DeletionClaimLive(now, deletionClaimTTL) {
		return ErrKeyDeletionInProgress
	}
	return nil
}

// settle ends c: it clears the claim (remove false) or deletes the claimed
// record (remove true), only while the claim is still c's.
func (c *deletionClaim) settle(ctx context.Context, remove bool) error {
	if c == nil || c.s == nil {
		return nil
	}
	store := c.s.keyPolicies.load()
	if store == nil {
		return nil
	}
	k := c.k
	ctx = context.WithoutCancel(ctx)
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()
	for range maxPolicyChargeAttempts {
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return err
		}
		// A claim another deletion took over (this one outlived its
		// lifetime) is that deletion's to settle.
		if !found || !rec.Deleting || rec.DeletingOwner != c.owner {
			return nil
		}
		if remove {
			// While the claim is held every writer refuses the record, so
			// nothing lands between this read and the delete.
			return store.Delete(ctx, k.tenant, k.backendName, k.keyID)
		}
		next := rec.Clone()
		next.ClearDeletionClaim()
		swapped, err := store.CompareAndPut(ctx, k.tenant, rec, next)
		if err != nil || swapped {
			return err
		}
	}
	return &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// deletionClaim is a deletion's claim on a key's policy record
// (refuseProtectedDeletion). Release gives it up when the deletion failed or
// left material; Finish removes the record with the key's last material.
// Both act only while the claim is still this deletion's, and the zero
// claim (no policy store) does nothing.
type deletionClaim struct {
	s     *XKMSService
	k     *versionedKey
	owner string
}

// Release clears the claim, best effort: a claim left behind expires
// (deletionClaimTTL).
func (c *deletionClaim) Release(ctx context.Context) {
	_ = c.settle(ctx, false)
}

// Finish removes the claimed record: the key's last material is gone, so a
// key created again under its ID starts with no counters or protection.
func (c *deletionClaim) Finish(ctx context.Context) error {
	return c.settle(ctx, true)
}

// deletionClaimTTL is how long a deletion claim refuses metadata updates and
// other deletions. A deletion that has not settled its claim by then died.
var deletionClaimTTL = 10 * time.Minute

// guardedDelete runs del, the deletion of the backend key cn of tenantID in
// the backend registered as backendName, behind the deletion-protection
// check and deletion claim XKMSService.DeleteKey takes. Deletes that reach a
// backend without the servicer -- the package-level DeleteKey and
// DeleteKeyByID, PIV slot regeneration -- go through it, so a protected key
// is refused with KeyDeletionProtectedError on every path. A version's
// backend key ("K--v2") is guarded by its key K's record.
//
// The key's version lock and version claim are held from before the deletion
// claim until the material is gone, as purgeIfDue holds them, so no rotation
// commits a version of a key that is being deleted. A rotation in flight, or
// one that committed since the deletion was asked for, refuses the deletion
// with a *keyversion.VersionConflictError and the key is kept. The version
// record goes with the key's last material, so its ID can be used again. del
// must not take the version lock.
func (s *XKMSService) guardedDelete(ctx context.Context, backendName, tenantID, cn string, del func() error) error {
	if s.keyPolicies.load() == nil {
		return del()
	}
	keyID, version := cn, uint32(0)
	if base, v, ok := keyversion.Parse(cn); ok {
		keyID, version = base, v
	}
	b, err := s.lookupBackend(backendName)
	if err != nil {
		return err
	}
	// A backend may find the key to delete by its CN alone, whatever tenant
	// the caller named, so every tenant holding a key under that CN in this
	// backend is checked and claimed: the guard covers whichever key the
	// backend deletes.
	keys, err := b.ListKeys(ctx)
	if err != nil {
		return err
	}
	var targets []*deletionTarget
	// settle ends every claim. gone reports, for a tenant, that no material
	// of its key is left.
	settle := func(deleted bool, gone func(tenant string) bool) error {
		var errs []error
		for _, t := range targets {
			errs = append(errs, t.settle(ctx, deleted, gone(t.k.tenant)))
		}
		return errors.Join(errs...)
	}
	kept := func(string) bool { return false }
	for _, tenant := range deletionTenants(keys, cn, recordTenant(tenantID)) {
		k := &versionedKey{backend: b, backendName: backendName, keyID: keyID, tenant: tenant}
		t, err := s.claimDeletion(ctx, k, version)
		if err != nil {
			return errors.Join(err, settle(false, kept))
		}
		targets = append(targets, t)
	}
	if s.deletionClaimedHook != nil {
		s.deletionClaimedHook(keyID)
	}
	delErr := del()
	// The records go with the key's last material; while other versions
	// survive they are kept, with the claims released.
	gone := kept
	if left, err := b.ListKeys(ctx); err == nil {
		gone = func(tenant string) bool { return len(versionsIn(left, keyID, tenant)) == 0 }
	}
	return errors.Join(delErr, settle(delErr == nil, gone))
}

// deletionTarget is one tenant's key a guardedDelete holds: its version claim
// and the deletion claim on its policy record.
type deletionTarget struct {
	k        *versionedKey
	versions *versionClaim
	claim    *deletionClaim
}

// claimDeletion takes k's version claim and then its deletion claim, for the
// deletion of version (0 for the key).
func (s *XKMSService) claimDeletion(ctx context.Context, k *versionedKey, version uint32) (*deletionTarget, error) {
	// Refused here without waiting for the version lock, which a deletion
	// under way holds until its material is gone.
	rec, err := s.loadPolicyRecord(ctx, k)
	if err != nil {
		return nil, err
	}
	if err := deletionRefused(rec, time.Now()); err != nil {
		return nil, err
	}
	asked, err := s.currentVersionIn(ctx, k)
	if err != nil {
		return nil, err
	}
	if s.deletionAskedHook != nil {
		s.deletionAskedHook(k.keyID)
	}
	versions, err := s.claimVersions(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return nil, err
	}
	t := &deletionTarget{k: k, versions: versions}
	// A rotation of this process that held the lock has committed: it won.
	current, err := s.currentVersionIn(ctx, k)
	if err == nil && current != asked {
		err = &keyversion.VersionConflictError{KeyID: k.keyID, Backend: k.backendName}
	}
	if err == nil {
		t.claim, err = s.refuseProtectedDeletion(ctx, k, version)
	}
	if err != nil {
		return nil, errors.Join(err, t.settle(ctx, false, false))
	}
	return t, nil
}

// settle ends t's claims. The version record goes first, while the deletion
// claim still keeps a rotation from starting, and only when no material is
// left (gone); the policy record goes when the deletion that took the last
// material succeeded.
func (t *deletionTarget) settle(ctx context.Context, deleted, gone bool) error {
	err := t.versions.Release(ctx, gone)
	if deleted && gone {
		return errors.Join(err, t.claim.Finish(ctx))
	}
	t.claim.Release(ctx)
	return err
}

// deletionTenants returns the record tenant of every key listed under cn,
// with requested, sorted and without repeats.
func deletionTenants(keys []*types.KeyAttributes, cn, requested string) []string {
	tenants := []string{requested}
	for _, attrs := range keys {
		if attrs != nil && attrs.CN == cn {
			tenants = append(tenants, recordTenant(attrs.TenantID))
		}
	}
	slices.Sort(tenants)
	return slices.Compact(tenants)
}

// guardPackageDelete runs del, the package-level deletion of the backend key
// attrs names, behind the initialized service's deletion protection. Before
// Initialize there is no policy store, so nothing is protected.
func guardPackageDelete(ctx context.Context, attrs *types.KeyAttributes, del func() error) error {
	svc, err := Get()
	if err != nil || attrs == nil {
		return del()
	}
	name := attrs.Backend
	if name == "" {
		name = svc.DefaultBackendName()
	}
	return svc.guardedDelete(ctx, name, attrs.TenantID, attrs.CN, del)
}

// loadPolicyRecord returns the record of k: the stored one, or the implicit
// one when the key has none or no store is wired.
func (s *XKMSService) loadPolicyRecord(ctx context.Context, k *versionedKey) (*keypolicy.Record, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return keypolicy.Implicit(k.keyID, k.backendName), nil
	}
	rec, _, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
	return rec, err
}

// admitKey applies k's record to a use of the key for op, after RBAC has
// authorized the request: a disabled or revoked key, a use the key's policy
// refuses, or an authenticated encryption past its AEAD usage limits is
// refused. Each size is one use over that many bytes; none is one use of
// no bytes.
//
// A key whose record counts its uses (keypolicy.Record.Tracks) has them
// counted here, under the record's lock, before the operation runs: an
// invocation that is attempted counts toward the limit whether or not it
// succeeds, which is the side NIST SP 800-38D §8.3 errs on. Counting may
// resolve k again to its newest version, so a caller reads k's version
// (k.current) only after admitKey returns.
func (s *XKMSService) admitKey(ctx context.Context, k *versionedKey, op keypolicy.Operation, sizes ...uint64) error {
	return s.admitKeyUse(ctx, k, op, keypolicy.CountsTowardSafety(op) && aeadKey(k), sizes...)
}

// aeadKey reports whether k is a symmetric AEAD key, the only kind whose
// encryptions are AEAD invocations its safety limit counts.
func aeadKey(k *versionedKey) bool {
	rep := k.representative()
	_, aead := symmetricKeyAlgorithms[rep.SymmetricAlgorithm]
	return aead && rep.KeyType != types.KeyTypeHMAC
}

// admitKeyUse is admitKey for a use whose mechanism the caller knows:
// metered says whether it is an AEAD invocation the safety limit counts.
// An RSA-OAEP or AES-CBC encryption is a use of the key, not a metered one.
func (s *XKMSService) admitKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, metered bool, sizes ...uint64) error {
	mode := meterNone
	if metered {
		mode = meterFull
	}
	return s.meterKeyUse(ctx, k, op, mode, sizes...)
}

// meterMode selects how meterKeyUse treats a use's safety limits.
type meterMode int

const (
	// meterNone counts the use and leaves the safety counters alone.
	meterNone meterMode = iota
	// meterFull checks the safety limits and charges an AEAD invocation.
	meterFull
	// meterCheck counts the use and refuses it when the safety limits are
	// already exhausted, charging nothing to them: the use may or may not
	// turn out to be an AEAD invocation (Encrypt with an unauthenticated
	// mode on a backend that may ignore it).
	meterCheck
	// meterLate charges an AEAD invocation to a use already counted under
	// meterCheck, once its output shows the backend ran its AEAD. It checks
	// only the safety limits; a refusal withholds that output.
	meterLate
)

// meterKeyUse is admitKeyUse with an explicit metering mode.
func (s *XKMSService) meterKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, sizes ...uint64) error {
	return s.meterKeyUseAt(ctx, k, op, mode, 0, sizes...)
}

// admitKeyAt is admitKey for a caller bound to one version of the key. A
// non-zero expect is checked under the record's lock, after any re-resolve
// and before anything is charged: when the key's current version is no
// longer expect, the operation is refused with a *KeyVersionMissingError
// and no version's counters move. Zero follows the key to its current
// version, as admitKey does.
func (s *XKMSService) admitKeyAt(ctx context.Context, k *versionedKey, op keypolicy.Operation, expect uint32, sizes ...uint64) error {
	mode := meterNone
	if keypolicy.CountsTowardSafety(op) && aeadKey(k) {
		mode = meterFull
	}
	return s.meterKeyUseAt(ctx, k, op, mode, expect, sizes...)
}

// admitKeyChecked is admitKey with check run on the version that will be
// used, under the record's lock, after any re-resolve and before anything is
// charged: a use check refuses moves no counter. Sign checks there the
// version and scheme the caller pinned, so a rotation between the caller's
// check and admission never spends a use (a MaxUsageCount's last) on a
// request that signs nothing.
func (s *XKMSService) admitKeyChecked(ctx context.Context, k *versionedKey, op keypolicy.Operation, check func(*versionedKey) error) error {
	mode := meterNone
	if keypolicy.CountsTowardSafety(op) && aeadKey(k) {
		mode = meterFull
	}
	return s.meterKeyUseChecked(ctx, k, op, mode, 0, check)
}

// meterKeyUseAt is meterKeyUse bound to version expect of the key when
// expect is non-zero (see admitKeyAt).
func (s *XKMSService) meterKeyUseAt(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, expect uint32, sizes ...uint64) error {
	return s.meterKeyUseChecked(ctx, k, op, mode, expect, nil, sizes...)
}

// meterKeyUseChecked is meterKeyUseAt with check, when not nil, run on the
// version to be used before anything is charged (see admitKeyChecked).
func (s *XKMSService) meterKeyUseChecked(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, expect uint32, check func(*versionedKey) error, sizes ...uint64) error {
	level, err := s.meterKeyUseLocked(ctx, k, op, mode, expect, check, sizes...)
	if err != nil {
		return err
	}
	// The host hears of a level the uses raised once they are recorded,
	// and outside the key's lock, so a slow callback holds up no other use.
	s.reportSafetyLevel(k, level)
	return nil
}

// meterKeyUseLocked is meterKeyUseChecked under the key's lock. It returns
// the safety level the counted uses raised the key to, "" when they raised
// none.
func (s *XKMSService) meterKeyUseLocked(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, expect uint32, check func(*versionedKey) error, sizes ...uint64) (string, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return "", nil
	}
	if len(sizes) == 0 {
		sizes = []uint64{0}
	}
	principal := callerSubject(ctx)

	// Every admitted use is counted, whether or not a limit is enforced.
	// Counting is one step under the record's lock: the counters are pointed
	// at the version k will use, checked and charged. A rotation moves them
	// to its new version under the same lock (keyRotated), and Material never
	// zeroes the counters of the version they count, so a use charged here is
	// never erased by a rotation publishing a newer version.
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()
	// The lock serialises this process only. The charge is saved with a
	// compare-and-swap against the record it was computed from, so a write by
	// another instance in between (a revocation, a policy change) is never
	// overwritten: the record is read again, checked again and charged again.
	// A busy key loses many swaps to other instances' uses, so a lost swap
	// is retried with backoff -- but at most maxPolicyUseAttempts times: the
	// lock is held throughout, so an unbounded retry under a context with no
	// deadline would block every other use of the key in this process. A use
	// that loses every attempt is refused with KeyPolicyConflictError, and
	// the caller may retry it.
	for attempt := range maxPolicyUseAttempts {
		if err := policyRetryWait(ctx, attempt, k); err != nil {
			return "", err
		}
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return "", err
		}
		// A key whose deletion is under way, or died before its material
		// went, is not used: the deletion is unresolved until it settles or
		// an operator update recovers the key. A retirement claims one
		// version only and leaves the key in use.
		if rec.Deleting && rec.DeletingVersion == 0 {
			return "", ErrKeyDeletionInProgress
		}
		var expected *keypolicy.Record
		if found {
			// The charge below edits rec's maps and pointers in place
			// (rotationReconciled moves the schedule), so the record the swap
			// compares against shares none of them.
			expected = rec.Clone()
		} else {
			// No record: the key is new, or it was deleted (with its record)
			// after k was resolved. The key is resolved again so a deleted
			// key's use is refused without recreating its record, and a key
			// created again under the same ID is charged from its own
			// versions, not the deleted key's.
			fresh, err := s.resolveKeyOf(ctx, k.backend, k.backendName, k.keyID, k.tenant)
			if err != nil {
				return "", err
			}
			*k = *fresh
		}
		counted := rec.Usage.Version
		if !rec.Material(k.record.Current) {
			// k was resolved before a rotation the counters have already moved
			// past (keyRotated runs after the new version is recorded), so the
			// key is resolved again and the operation uses, and is charged to,
			// the new version.
			fresh, err := s.resolveKeyOf(ctx, k.backend, k.backendName, k.keyID, k.tenant)
			if err != nil {
				return "", err
			}
			*k = *fresh
			if !rec.Material(k.record.Current) {
				return "", &KeyVersionMissingError{KeyID: k.keyID, Version: rec.Usage.Version}
			}
		}
		if expect != 0 && k.record.Current != expect {
			return "", &KeyVersionMissingError{KeyID: k.keyID, Version: expect}
		}
		if check != nil {
			if err := check(k); err != nil {
				return "", err
			}
		}
		// Each attempt checks the policy at its own time, after its read: a
		// retry that waited past a deadline is refused.
		now := time.Now()
		if rec.Usage.Version != counted && (counted != 0 || rec.Usage.Version > 1) {
			// The counters moved to a version a rotation published, which
			// keyRotated did not reconcile: its schedule moves on here. A key
			// never used before (counted 0) is reconciled too once it is past
			// version 1, from when that version was created.
			rotationReconciled(rec, rec.Usage.Version, versionCreatedAt(k, now))
		}
		// The uses that cross the key's rotate-on-limit threshold mark it
		// due in this same guarded write; the scheduler rotates it on its
		// next tick, never this operation.
		before := rec.UsagePercent()
		for _, n := range sizes {
			if mode == meterLate {
				if err := rec.CheckSafety(n); err != nil {
					return "", err
				}
				rec.ChargeSafety(n)
				continue
			}
			if err := rec.CheckMetered(principal, op, mode != meterNone, n, now); err != nil {
				return "", err
			}
			rec.UseMetered(op, mode == meterFull, n, now)
		}
		crossed := rec.Crossed(before, now)
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, rec)
		if err != nil {
			return "", err
		}
		if testHookAdmitSwapLost != nil && testHookAdmitSwapLost() {
			swapped = false
		}
		if swapped {
			return crossed.Level, nil
		}
	}
	return "", &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// testHookAdmitSwapLost, when set by a test and returning true, makes
// admitKeyUse treat its guarded save as lost to a concurrent writer.
var testHookAdmitSwapLost func() bool

// updatePolicyRecord applies change to k's record under its lock and stores
// the result: a record left with nothing to store is deleted, so the key
// falls back to the implicit record. A record created here is owned by the
// caller.
func (s *XKMSService) updatePolicyRecord(ctx context.Context, k *versionedKey, change func(rec *keypolicy.Record, now time.Time) error) (*keypolicy.Record, error) {
	return s.updatePolicyRecordWith(ctx, k, policyUpdate{}, change)
}

// policyUpdate tunes updatePolicyRecordWith for a caller that knows more
// about the key than a generic update does.
type policyUpdate struct {
	// resolved: k was listed by this request just before the update, so a
	// missing record does not list the key's versions again.
	resolved bool
	// keepClaim: the change deletes no key material (it schedules a
	// deletion), so a live deletion claim neither refuses it nor is
	// cleared by it; the claim's owner settles it as before.
	keepClaim bool
}

// updatePolicyRecordWith is updatePolicyRecord with the options of opts.
func (s *XKMSService) updatePolicyRecordWith(ctx context.Context, k *versionedKey, opts policyUpdate, change func(rec *keypolicy.Record, now time.Time) error) (*keypolicy.Record, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()

	// The lock serialises this process only. The change is saved with a
	// compare-and-swap against the record it was applied to, as admission
	// saves a charge, so a use another instance counted in between is never
	// overwritten: the record is read again and the change applied again.
	// The attempts are bounded by maxPolicyChargeAttempts, fewer than a
	// use's maxPolicyUseAttempts: a rotation's reconciliation runs here with no deadline and may
	// give up (admission reconciles the record later).
	for attempt := range maxPolicyChargeAttempts {
		if err := policyRetryWait(ctx, attempt, k); err != nil {
			return nil, err
		}
		// change may edit the record's maps and pointers in place, so the
		// record the swap compares against is a second, separate read. Should
		// another writer land between the two reads, the swap fails and the
		// change is applied again.
		expected, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return nil, err
		}
		if !found {
			expected = nil
		}
		rec, stillFound, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return nil, err
		}
		if stillFound != found {
			continue
		}
		now := time.Now()
		claimLive := rec.DeletionClaimLive(now, deletionClaimTTL)
		if claimLive && !opts.keepClaim {
			return nil, ErrKeyDeletionInProgress
		}
		// A claim past its lifetime is a deletion that died: the update
		// recovers the key from it, so an operator can secure a surviving
		// key without deleting it. A claim settled later by its owner finds
		// the record no longer its own and leaves it alone.
		if !claimLive {
			rec.ClearDeletionClaim()
		}
		if !found && k.backend != nil && !opts.resolved {
			// No record: the key is new, or a deletion removed it (with its
			// material) after k was resolved. The key is resolved again so
			// an update never creates a record for a deleted key, which a
			// key created again under the same ID would inherit.
			if _, err := s.resolveKeyOf(ctx, k.backend, k.backendName, k.keyID, k.tenant); err != nil {
				return nil, err
			}
		}
		// A record admission created to count uses is initialized here too.
		if !found || rec.CreatedAt == 0 {
			rec.CreatedAt = now.Unix()
			rec.Owner = callerSubject(ctx)
		}
		if err := change(rec, now); err != nil {
			return nil, err
		}
		rec.UpdatedAt = now.Unix()

		if rec.Empty() && !found {
			return rec, nil
		}
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, rec)
		if err != nil {
			return nil, err
		}
		if !swapped {
			continue
		}
		// A record left empty is kept, not deleted: a delete by name could
		// remove a record another instance changed after this swap (a
		// revocation), and an empty record enforces nothing.
		return rec, nil
	}
	return nil, &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// policyRetryWait runs before each read of a policy record whose guarded
// save is retried: the first attempt goes at once, a retry waits a short
// jittered backoff (so instances that lost to each other do not collide
// again in step) and stops when the request ends.
func policyRetryWait(ctx context.Context, attempt int, k *versionedKey) error {
	if err := ctx.Err(); err != nil {
		return policyRetryEnded(k, err)
	}
	if attempt == 0 {
		return nil
	}
	timer := time.NewTimer(policyRetryJitter(attempt))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return policyRetryEnded(k, ctx.Err())
	case <-timer.C:
		return nil
	}
}

// policyRetryJitter returns the wait before retry attempt: zero for the
// first attempt, otherwise a uniform draw from [ceiling/2, ceiling], where
// the ceiling doubles from 1 ms per attempt and is capped at
// maxPolicyRetryBackoff. The draw comes from crypto/rand; should it fail,
// the wait is the full ceiling.
func policyRetryJitter(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	ceiling := min(time.Millisecond<<min(attempt-1, 6), maxPolicyRetryBackoff)
	half := ceiling / 2
	n, err := crand.Int(crand.Reader, big.NewInt(int64(ceiling-half)+1))
	if err != nil {
		return ceiling
	}
	return half + time.Duration(n.Int64())
}

// policyRetryEnded reports a guarded save given up because its request
// ended: the context's error, so the caller sees a cancellation or a
// deadline, not a refusal of the use.
func policyRetryEnded(k *versionedKey, cause error) error {
	return fmt.Errorf("xkms: key %s/%s policy record not saved: %w", k.backendName, k.keyID, cause)
}

// maxPolicyRetryBackoff caps the wait between two attempts of a guarded save.
const maxPolicyRetryBackoff = 50 * time.Millisecond

// maxPolicyChargeAttempts bounds how many times a policy change or a
// deletion's claim on a key's policy record is read again after another
// writer changed it between the read and the guarded save, and how many times
// a metadata read resolves a rotating key again. A use is bounded by
// maxPolicyUseAttempts instead: admitKeyUse refuses a use that loses every
// attempt with KeyPolicyConflictError.
const maxPolicyChargeAttempts = 8

// maxPolicyUseAttempts bounds admitKeyUse's guarded saves. It is higher than
// maxPolicyChargeAttempts because a use on a busy key is expected to lose
// swaps to other instances' uses and should seldom be refused for that;
// with the backoff capped at maxPolicyRetryBackoff the bound also caps how
// long one use holds the key's lock.
const maxPolicyUseAttempts = 64

// KeyPolicyConflictError reports a policy change or deletion claim on the
// key's policy record that lost every guarded save to concurrent writers of
// that record, or a metadata read that never caught the key's current
// version. Nothing was changed; the caller may try again.
type KeyPolicyConflictError struct {
	KeyID   string
	Backend string
}

func (e *KeyPolicyConflictError) Error() string {
	return fmt.Sprintf("xkms: key %s/%s policy record changed concurrently; retry the request", e.Backend, e.KeyID)
}
