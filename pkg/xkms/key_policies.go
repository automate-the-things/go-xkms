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
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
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
// once for each level the uses of k just raised it to, in order.
func (s *XKMSService) reportSafetyLevel(k *versionedKey, levels []string) {
	fn := s.onSafetyLevel.Load()
	if fn == nil {
		return
	}
	for _, level := range levels {
		(*fn)(SafetyKey{Tenant: k.tenant, Backend: k.backendName, KeyID: k.keyID}, level)
	}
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
	return s.admitKeyUse(ctx, k, op, keyUse{}, sizes...)
}

// aeadKey reports whether k is a symmetric AEAD key, the only kind whose
// encryptions are AEAD invocations its safety limit counts.
func aeadKey(k *versionedKey) bool {
	rep := k.representative()
	_, aead := symmetricKeyAlgorithms[rep.SymmetricAlgorithm]
	return aead && rep.KeyType != types.KeyTypeHMAC
}

// defaultMeter is the metering mode of a use of k for op whose mechanism the
// caller does not name: an AEAD key's encryptions are AEAD invocations.
func defaultMeter(k *versionedKey, op keypolicy.Operation) meterMode {
	if keypolicy.CountsTowardSafety(op) && aeadKey(k) {
		return meterFull
	}
	return meterNone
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

// meterKeyUse is admitKey with an explicit metering mode. A
// meterLate charge belongs to a use already decided and audited under
// meterCheck: an accepted charge writes no event of its own; a refused one
// withholds that use's output and is written as the use's final event, a
// denial.
func (s *XKMSService) meterKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, sizes ...uint64) error {
	if mode == meterLate {
		return s.meterLateAt(ctx, k, op, 0, sizes...)
	}
	use := keyUse{}
	return s.gateKeyMetered(ctx, k, op, mode, func() string { return keyUseVersions(k, []keyUse{use}) }, &use, nil, nil, sizes...)
}

// meterLateAt is the late AEAD charge of a use that ran on version (0: the
// current version k was resolved to). The use's allow event was written under
// meterCheck. A late charge that is refused withholds the use's output, so
// the refusal is recorded as the use's final event: the trail never ends on
// an allow for a use whose result was not returned. A key rotated since the
// use ran is refused rather than charged (lateVersionCurrent): the counters
// are the current version's, and the version that ran is no longer the one
// they count, so charging them would bill the new version for the old one's
// invocation. Both the refusal and the charge name the version that ran.
func (s *XKMSService) meterLateAt(ctx context.Context, k *versionedKey, op keypolicy.Operation, version uint32, sizes ...uint64) error {
	store := s.keyPolicies.load()
	if store == nil {
		return nil
	}
	if version == 0 {
		version = k.record.Current
	}
	refuse := s.supersedeKeyUse(ctx, k, op, func() string { return keyVersionList(version) }, nil)
	charge := func(decision error) (bool, error) {
		if decision != nil {
			return false, refuse(decision)
		}
		return true, nil
	}
	levels, err := s.admitKeyDecision(ctx, store, k, op, meterLate, version, charge, refuse, nil, sizes...)
	// A late charge raises the level too; the host hears of it outside
	// the key's lock.
	s.reportSafetyLevel(k, levels)
	return err
}

// lateVersionCurrent refuses the late charge of a use of k that ran on
// version once the key's version record holds another current version. The
// record is read here because neither k nor the policy record can tell: a
// rotation commits its version, and disables the versions it does not retain,
// before keyRotated moves the policy record's counters, so until then both
// still name the version that ran. A version record that cannot be read
// refuses the charge with the read's error.
func (s *XKMSService) lateVersionCurrent(ctx context.Context, k *versionedKey, version uint32) error {
	current, err := s.currentVersionIn(ctx, k)
	if err != nil {
		return err
	}
	if current != version {
		return &KeyVersionMissingError{KeyID: k.keyID, Version: version}
	}
	return nil
}

// admitKeyAt is admitKey for a caller bound to one version of the key. A
// non-zero expect is checked inside the decision, after any re-resolve and
// before anything is charged: when the key's current version is no longer
// expect, the use is a denial with a *KeyVersionMissingError and no
// version's counters move. Zero follows the key to its current version, as
// admitKey does.
func (s *XKMSService) admitKeyAt(ctx context.Context, k *versionedKey, op keypolicy.Operation, expect uint32, sizes ...uint64) error {
	if expect == 0 {
		return s.admitKey(ctx, k, op, sizes...)
	}
	use := keyUse{check: func(v keyVersion) error {
		if v.number != expect {
			return &KeyVersionMissingError{KeyID: k.keyID, Version: expect}
		}
		return nil
	}}
	return s.admitKeyUse(ctx, k, op, use, sizes...)
}

// admitKeyChecked is admitKey with check run on the version that will be
// used, inside the use's decision, after any re-resolve and before anything
// is charged: a use check refuses moves no counter and is audited as a
// denial. Sign checks there the version and scheme the caller pinned, so a
// rotation between the caller's check and admission never spends a use (a
// MaxUsageCount's last) on a request that signs nothing.
func (s *XKMSService) admitKeyChecked(ctx context.Context, k *versionedKey, op keypolicy.Operation, check func(*versionedKey) error) error {
	return s.meterKeyUseChecked(ctx, k, op, defaultMeter(k, op), 0, check)
}

// meterKeyUseChecked is meterKeyUse bound to version expect of the key when
// expect is non-zero (see admitKeyAt), with check, when not nil, run on the
// key resolved to the version to be used before anything is charged (see
// admitKeyChecked).
func (s *XKMSService) meterKeyUseChecked(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, expect uint32, check func(*versionedKey) error, sizes ...uint64) error {
	if expect == 0 && check == nil {
		return s.meterKeyUse(ctx, k, op, mode, sizes...)
	}
	use := keyUse{check: func(v keyVersion) error {
		if expect != 0 && v.number != expect {
			return &KeyVersionMissingError{KeyID: k.keyID, Version: expect}
		}
		if check != nil {
			return check(k)
		}
		return nil
	}}
	return s.gateKeyMetered(ctx, k, op, mode, func() string { return keyUseVersions(k, []keyUse{use}) }, &use, nil, nil, sizes...)
}

// keyUse names the key versions one use may run with.
type keyUse struct {
	// requested is the version the request names; 0 names none.
	requested uint32
	// trial is set when a use naming no version tries every enabled version.
	trial bool
	// single is set when a use naming no version takes the key's one
	// enabled version (an input a wrong key does not reliably fail on)
	// instead of the current version.
	single bool
	// check, when set, refuses a use of the resolved version inside the
	// decision (a sensitive key's material export), before anything runs.
	check func(keyVersion) error
	// inDecision runs the use's backend operation inside the decision,
	// before its event is written, for an operation whose refusal only the
	// backend can tell (an export of a key that is not exportable).
	inDecision bool
}

// version resolves the one version a use that is not a trial takes: the
// requested version when enabled, else the single enabled version for a
// single use, else the current version.
func (u keyUse) version(k *versionedKey) (keyVersion, error) {
	if u.single {
		return k.singleVersion(u.requested)
	}
	return k.use(u.requested)
}

// selected lists the versions use selects in k: the named one, every enabled
// one for a trial, else the current one.
func (u keyUse) selected(k *versionedKey) []uint32 {
	if u.requested != 0 {
		return []uint32{u.requested}
	}
	if k.record == nil {
		return nil
	}
	if !u.trial && !u.single {
		return []uint32{k.record.Current}
	}
	return k.record.Enabled()
}

// keyUseVersions is the audit record of the versions uses select in k, each
// listed once in first-selected order.
func keyUseVersions(k *versionedKey, uses []keyUse) string {
	seen := make(map[uint32]bool)
	var names []string
	for _, u := range uses {
		for _, n := range u.selected(k) {
			if !seen[n] {
				seen[n] = true
				names = append(names, fmt.Sprint(n))
			}
		}
	}
	return strings.Join(names, ",")
}

// keyVersionList is the audit record of the versions ns, each listed once in
// first-listed order.
func keyVersionList(ns ...uint32) string {
	seen := make(map[uint32]bool, len(ns))
	names := make([]string, 0, len(ns))
	for _, n := range ns {
		if n != 0 && !seen[n] {
			seen[n] = true
			names = append(names, fmt.Sprint(n))
		}
	}
	return strings.Join(names, ",")
}

// admitKeyUse is admitKey for a use selecting its versions as use says, and
// records those versions in the key-use audit event.
func (s *XKMSService) admitKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, use keyUse, sizes ...uint64) error {
	return s.admitKeyUses(ctx, k, op, []keyUse{use}, sizes...)
}

// admitKeyUses is admitKeyUse for a request carrying several uses, such as a
// batch; with no policy store the use is an implicit allow, still audited.
func (s *XKMSService) admitKeyUses(ctx context.Context, k *versionedKey, op keypolicy.Operation, uses []keyUse, sizes ...uint64) error {
	// A single use of a known version (the current one, or the one it
	// names) resolves that version inside the decision: one whose material
	// is unavailable is a denial, never an allow the caller then fails.
	var known *keyUse
	if len(uses) == 1 && !uses[0].trial && !uses[0].inDecision {
		known = &uses[0]
	}
	return s.gateKeyUse(ctx, k, op, func() string { return keyUseVersions(k, uses) }, known, nil, sizes...)
}

// keyUseRun is the operation a gated use runs once it is allowed. It reports
// the versions it actually used, for the audit event; "" leaves the versions
// the use selected.
type keyUseRun func() (version string, err error)

// keyUseRunRecorded is the version a run reports when it wrote the event
// of every use it ran itself (a batch whose items are uses of their own):
// the gate writes none.
const keyUseRunRecorded = "\x00recorded"

// admitKeyRun is admitKeyUse for an operation whose version is known only once
// it runs, such as a trial verification: run runs inside the gate, and the
// audit event names the version it used.
func (s *XKMSService) admitKeyRun(ctx context.Context, k *versionedKey, op keypolicy.Operation, use keyUse, run keyUseRun, sizes ...uint64) error {
	// A use naming its version is known before it runs, trial or not: its
	// backend operation runs only after its event is written.
	if use.requested != 0 {
		use.trial = false
	}
	// A use run inside the decision is known too when it carries a check:
	// the check is part of the decision, before anything runs or is
	// charged, and the run still runs inside the decision.
	var known *keyUse
	if !use.trial && (!use.inDecision || use.check != nil) {
		known = &use
	}
	return s.gateKeyUse(ctx, k, op, func() string { return keyUseVersions(k, []keyUse{use}) }, known, run, sizes...)
}

// gateKeyUse decides one use of k, runs run when it is allowed, and writes the
// use's audit event. The charge of a counted use is persisted only after its
// event is written, under the record's lock, so a failed audit write neither
// charges the key nor returns a result.
func (s *XKMSService) gateKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, selected func() string, known *keyUse, run keyUseRun, sizes ...uint64) error {
	return s.gateKeyUses(ctx, k, op, selected, known, run, nil, sizes...)
}

// gateKeyUses is gateKeyUse for a run of several uses, one per size, some
// of which the run itself may refuse: admitted, called once the run is
// done, reports which uses ran (nil: every use did). A refused use is
// audited by the run as a denial of its own and is not charged.
// keyUseAuditFailure is a run's failure to write the event of a use it
// decided itself: the gate returns err and writes no event of its own.
type keyUseAuditFailure struct{ err error }

func (f *keyUseAuditFailure) Error() string { return f.err.Error() }
func (f *keyUseAuditFailure) Unwrap() error { return f.err }

func (s *XKMSService) gateKeyUses(ctx context.Context, k *versionedKey, op keypolicy.Operation, selected func() string, known *keyUse, run keyUseRun, admitted func() []bool, sizes ...uint64) error {
	return s.gateKeyMetered(ctx, k, op, defaultMeter(k, op), selected, known, run, admitted, sizes...)
}

// gateKeyMetered is gateKeyUses for a use metered as mode says.
func (s *XKMSService) gateKeyMetered(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, selected func() string, known *keyUse, run keyUseRun, admitted func() []bool, sizes ...uint64) error {
	return s.gateKeyItems(ctx, k, op, mode, selected, nil, known, run, admitted, sizes...)
}

// gateKeyItems is gateKeyMetered for a batch whose items are uses of their
// own: a refusal the gate decides for the whole batch (a revoked key, an
// exhausted allowance) is written as one denial per item, each naming the
// version items reports for it. A nil items writes one event.
func (s *XKMSService) gateKeyItems(ctx context.Context, k *versionedKey, op keypolicy.Operation, mode meterMode, selected func() string, items func() []string, known *keyUse, run keyUseRun, admitted func() []bool, sizes ...uint64) error {
	// No backend operation, not even a trial one, runs while no audit sink
	// is configured: its use could never be recorded.
	if s.keyUseAudit.load() == nil {
		return ErrKeyUseAuditNotConfigured
	}
	// after is the backend operation of a use whose version is known before
	// it runs: it runs only once the use's event is written and its charge
	// persisted, so a use that cannot be recorded never reaches the backend.
	var after keyUseRun
	// allowed is the version the use was decided for. A refusal that
	// supersedes the decision names it: by then k may be resolved again, to
	// the version of the rotation that refused the use.
	var allowed string
	finish := func(decision error) (bool, error) {
		if decision == nil && known != nil {
			// The version is resolved inside the decision: one that is
			// unavailable is a denial, before anything runs.
			if v, err := known.version(k); err != nil {
				decision = err
			} else if known.check != nil {
				decision = known.check(v)
			}
		}
		outcome, reason, decided := keyUseDecision(decision)
		if !decided {
			return false, decision
		}
		version := selected()
		var opErr error
		// ranDenied is set when the run refused the use itself, having
		// recorded every other item's denial.
		ranDenied := false
		// recorded is set when the run wrote every use's event itself.
		recorded := false
		if decision == nil && run != nil {
			if known != nil && !known.inDecision {
				after = run
			} else {
				var used string
				switch used, opErr = run(); used {
				case "":
				case keyUseRunRecorded:
					recorded = true
				default:
					version = used
				}
				// A run that could not record a use of its own fails
				// with that error, before the use's event.
				var failed *keyUseAuditFailure
				if errors.As(opErr, &failed) {
					return false, failed.err
				}
				// The use's version is part of the decision: a run refused
				// because its selected version is unavailable is a denial.
				if o, r, d := keyUseDecision(opErr); d && opErr != nil {
					outcome, reason, decision = o, r, opErr
					ranDenied = true
				}
			}
		}
		versions := []string{version}
		if recorded {
			versions = nil
		} else if decision != nil && !ranDenied && items != nil {
			// The gate refused the whole batch: every item is a denied use.
			versions = items()
		}
		for _, v := range versions {
			if err := s.auditKeyUse(ctx, k, op, v, outcome, reason); err != nil {
				return false, err
			}
		}
		if decision != nil {
			after = nil
			return false, decision
		}
		allowed = version
		return true, opErr
	}
	if s.beforeKeyGate != nil {
		s.beforeKeyGate(k)
	}
	var err error
	if store := s.keyPolicies.load(); store == nil {
		_, err = finish(nil)
	} else {
		var levels []string
		levels, err = s.admitKeyDecision(ctx, store, k, op, mode, 0, finish, s.supersedeKeyUse(ctx, k, op, func() string { return allowed }, func() { after = nil }), admitted, sizes...)
		// The host hears of a level the uses raised once they are recorded,
		// and outside the key's lock, so a slow callback holds up no other use.
		s.reportSafetyLevel(k, levels)
	}
	if err != nil || after == nil {
		return err
	}
	_, err = after()
	return err
}

// supersedeKeyUse returns the recorder of a refusal that settles a use
// already decided and audited as allowed (a lost policy swap re-decided, a
// late AEAD charge refused): the refusal is written as the use's final
// event and returned, and drop, when set, cancels the use's deferred
// backend operation. A refusal whose event cannot be written fails with
// the write's error.
func (s *XKMSService) supersedeKeyUse(ctx context.Context, k *versionedKey, op keypolicy.Operation, selected func() string, drop func()) func(decision error) error {
	return func(decision error) error {
		if drop != nil {
			drop()
		}
		outcome, reason, decided := keyUseDecision(decision)
		if !decided || outcome == audit.OutcomeAllow {
			return decision
		}
		if err := s.auditKeyUse(ctx, k, op, selected(), outcome, reason); err != nil {
			return err
		}
		return decision
	}
}

// admitKeyDecision is the per-key policy gate's decision for one use of k;
// finish audits the decision (running the use when allowed) and reports
// whether the use may be charged. It returns the safety levels the charged
// uses raised the key to, in rising order, none when they raised none. ran is
// the version a meterLate use ran on; the other modes do not read it.
func (s *XKMSService) admitKeyDecision(ctx context.Context, store *keypolicy.Store, k *versionedKey, op keypolicy.Operation, mode meterMode, ran uint32, finish func(decision error) (bool, error), superseded func(decision error) error, admitted func() []bool, sizes ...uint64) ([]string, error) {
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
	// overwritten: the record is read again and charged again. A busy key
	// loses many swaps to other instances' uses, so a lost swap is retried
	// with backoff -- but at most maxPolicyUseAttempts times: the lock is held
	// throughout, so an unbounded retry under a context with no deadline
	// would block every other use of the key in this process. A use that
	// loses every attempt is refused with KeyPolicyConflictError, and the
	// caller may retry it.
	//
	// The use is decided, audited (and, for a run, run) once, on the first
	// read that reaches the decision; a retry after a lost swap decides the
	// use again on the record it read. A retry that now refuses it (another
	// instance revoked the key or exhausted its allowance) or that finds the
	// key rotated to another version records that refusal as the use's
	// final event, through superseded, and returns it: the trail ends on
	// the decision the conditional write settled, a deferred backend use
	// never runs, and no other version is charged.
	charge := func(rec *keypolicy.Record, n uint64, now time.Time) {
		if mode == meterLate {
			rec.ChargeSafety(n)
			return
		}
		rec.UseMetered(op, mode == meterFull, n, now)
	}
	decided := false
	var decidedCurrent uint32
	var mask []bool
	var opErr error
	for attempt := range maxPolicyUseAttempts {
		if err := policyRetryWait(ctx, attempt, k); err != nil {
			return nil, err
		}
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return nil, err
		}
		// A key whose deletion is under way, or died before its material
		// went, is not used: the deletion is unresolved until it settles or
		// an operator update recovers the key. A retirement claims one
		// version only and leaves the key in use.
		// The claim is a key-unavailable denial, audited and never
		// charged.
		if rec.Deleting && rec.DeletingVersion == 0 {
			if decided {
				return nil, superseded(ErrKeyDeletionInProgress)
			}
			_, err := finish(ErrKeyDeletionInProgress)
			return nil, err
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
			fresh, err := s.resolveKeySelected(ctx, k.backend, k.backendName, k.keyID, k.tenant, k.selector)
			if err != nil {
				return nil, err
			}
			k.rebind(fresh)
		}
		counted := rec.Usage.Version
		if !rec.Material(k.record.Current) {
			// k was resolved before a rotation the counters have already moved
			// past (keyRotated runs after the new version is recorded), so the
			// key is resolved again and the operation uses, and is charged to,
			// the new version.
			fresh, err := s.resolveKeySelected(ctx, k.backend, k.backendName, k.keyID, k.tenant, k.selector)
			if err != nil {
				return nil, err
			}
			k.rebind(fresh)
			if !rec.Material(k.record.Current) {
				return nil, &KeyVersionMissingError{KeyID: k.keyID, Version: rec.Usage.Version}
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
		// Every attempt checks every use, against the counters the uses
		// before it in the request have already charged.
		probe := rec.Clone()
		var decision error
		if mode == meterLate {
			// Read on every attempt: a rotation may commit between a lost
			// swap and its retry.
			decision = s.lateVersionCurrent(ctx, k, ran)
		}
		for _, n := range sizes {
			if decision != nil {
				break
			}
			if mode == meterLate {
				decision = probe.CheckSafety(n)
			} else {
				decision = probe.CheckMetered(principal, op, mode != meterNone, n, now)
			}
			if decision == nil {
				charge(probe, n, now)
			}
		}
		if decided && decision == nil && k.record.Current != decidedCurrent {
			// A rotation by another instance landed after the use was
			// decided for decidedCurrent: the use is not moved to, nor
			// charged to, the new version.
			decision = &KeyVersionMissingError{KeyID: k.keyID, Version: decidedCurrent}
		}
		if decided && decision != nil {
			// A write by another instance (a revocation, a policy change)
			// landed after the use was decided and before its charge: the
			// charge is refused, and the use's output with it.
			return nil, superseded(decision)
		}
		if !decided {
			ok, err := finish(decision)
			if !ok {
				return nil, err
			}
			decided, opErr, decidedCurrent = true, err, k.record.Current
			if admitted != nil {
				// Some uses may have been refused inside the run: each is a
				// denial of its own and is not charged.
				mask = admitted()
			}
		}
		// The uses that cross the key's rotate-on-limit threshold mark it
		// due in this same guarded write; the scheduler rotates it on its
		// next tick, never this operation.
		before := rec.Usage
		// A nil mask admits every use; a mask admits use i only when it
		// covers i and marks it.
		chargeAll := mask == nil
		for i, n := range sizes {
			if chargeAll || (i < len(mask) && mask[i]) {
				charge(rec, n, now)
			}
		}
		crossed := rec.Crossed(before, now)
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, rec)
		if err != nil {
			return nil, err
		}
		if testHookAdmitSwapLost != nil && testHookAdmitSwapLost() {
			swapped = false
		}
		if swapped {
			return crossed.Level, opErr
		}
	}
	return nil, &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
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
