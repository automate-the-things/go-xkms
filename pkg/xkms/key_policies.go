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
	"errors"
	"fmt"
	"math/rand/v2"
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

// requirePolicyStore returns the key-policy store, or
// ErrKeyPoliciesNotConfigured.
func (s *XKMSService) requirePolicyStore() (*keypolicy.Store, error) {
	store := s.keyPolicies.load()
	if store == nil {
		return nil, ErrKeyPoliciesNotConfigured
	}
	return store, nil
}

// loadPolicyRecord returns the record of k: the stored one, or the implicit
// one when the key has none or no store is wired.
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

// ErrKeyDeletionInProgress refuses a metadata update of a key a deletion
// has claimed.
var ErrKeyDeletionInProgress = errors.New("keystore: key is being deleted")

// refuseProtectedDeletion refuses to delete k while its policy record has
// deletion protection set, and otherwise claims the record for the deletion
// (keypolicy.Record.Deleting). It runs before any backend call; release
// clears the claim of a deletion that fails before removing the record.
func (s *XKMSService) refuseProtectedDeletion(ctx context.Context, k *versionedKey) (release func(), err error) {
	store := s.keyPolicies.load()
	if store == nil {
		return func() {}, nil
	}
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()

	// The check and the claim are one compare-and-swap against the record
	// read: protection another instance enables after the read fails the
	// swap, and an update after the swap sees the claim and is refused.
	for range maxPolicyChargeAttempts {
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return nil, err
		}
		if rec.DeletionProtection {
			return nil, &KeyDeletionProtectedError{KeyID: k.keyID}
		}
		var expected *keypolicy.Record
		if found {
			expected = rec
		}
		claimed := rec.Clone()
		claimed.Deleting = true
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, claimed)
		if err != nil {
			return nil, err
		}
		if swapped {
			return func() { s.releaseDeletionClaim(ctx, k) }, nil
		}
	}
	return nil, &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// releaseDeletionClaim clears the claim of a deletion that failed before
// removing the key's record, so its metadata can be updated again. It is
// best effort: a claim left behind is cleared by the next deletion, which
// removes the record, and refuses only metadata updates meanwhile.
func (s *XKMSService) releaseDeletionClaim(ctx context.Context, k *versionedKey) {
	store := s.keyPolicies.load()
	if store == nil {
		return
	}
	ctx = context.WithoutCancel(ctx)
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()
	for range maxPolicyChargeAttempts {
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil || !found || !rec.Deleting {
			return
		}
		next := rec.Clone()
		next.Deleting = false
		if swapped, err := store.CompareAndPut(ctx, k.tenant, rec, next); err != nil || swapped {
			return
		}
	}
}

// guardedDelete runs del, the deletion of the backend key cn of tenantID in
// the backend registered as backendName, behind the deletion-protection
// check and deletion claim XKMSService.DeleteKey takes. Deletes that reach a
// backend without the servicer -- the package-level DeleteKey and
// DeleteKeyByID, PIV slot regeneration -- go through it, so a protected key
// is refused with KeyDeletionProtectedError on every path. A version's
// backend key ("K--v2") is guarded by its key K's record.
func (s *XKMSService) guardedDelete(ctx context.Context, backendName, tenantID, cn string, del func() error) error {
	keyID := cn
	if base, _, ok := keyversion.Parse(cn); ok {
		keyID = base
	}
	k := &versionedKey{backendName: backendName, keyID: keyID, tenant: recordTenant(tenantID)}
	release, err := s.refuseProtectedDeletion(ctx, k)
	if err != nil {
		return err
	}
	defer release()
	return del()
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
	store := s.keyPolicies.load()
	if store == nil {
		return nil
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
			return err
		}
		rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
		if err != nil {
			return err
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
				return err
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
				return err
			}
			*k = *fresh
			if !rec.Material(k.record.Current) {
				return &KeyVersionMissingError{KeyID: k.keyID, Version: rec.Usage.Version}
			}
		}
		// Each attempt checks the policy at its own time, after its read: a
		// retry that waited past a deadline is refused.
		now := time.Now()
		if counted != 0 && rec.Usage.Version != counted {
			// The counters moved to a version a rotation published, which
			// keyRotated did not reconcile: its schedule moves on here.
			rotationReconciled(rec, versionCreatedAt(k, now))
		}
		for _, n := range sizes {
			if err := rec.CheckMetered(principal, op, metered, n, now); err != nil {
				return err
			}
			rec.UseMetered(op, metered, n, now)
		}
		swapped, err := store.CompareAndPut(ctx, k.tenant, expected, rec)
		if err != nil {
			return err
		}
		if testHookAdmitSwapLost != nil && testHookAdmitSwapLost() {
			swapped = false
		}
		if swapped {
			return nil
		}
	}
	return &KeyPolicyConflictError{KeyID: k.keyID, Backend: k.backendName}
}

// testHookAdmitSwapLost, when set by a test and returning true, makes
// admitKeyUse treat its guarded save as lost to a concurrent writer.
var testHookAdmitSwapLost func() bool

// updatePolicyRecord applies change to k's record under its lock and stores
// the result: a record left with nothing to store is deleted, so the key
// falls back to the implicit record. A record created here is owned by the
// caller.
func (s *XKMSService) updatePolicyRecord(ctx context.Context, k *versionedKey, change func(rec *keypolicy.Record, now time.Time) error) (*keypolicy.Record, error) {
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
	// The attempts are bounded, not retried until the request ends as a use
	// is: a rotation's reconciliation runs here with no deadline and may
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
		if rec.Deleting {
			return nil, ErrKeyDeletionInProgress
		}
		now := time.Now()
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
	ceiling := min(time.Millisecond<<min(attempt-1, 6), maxPolicyRetryBackoff)
	// #nosec G404 -- backoff jitter, not a secret.
	wait := ceiling/2 + rand.N(ceiling/2+1)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return policyRetryEnded(k, ctx.Err())
	case <-timer.C:
		return nil
	}
}

// policyRetryEnded reports a guarded save given up because its request
// ended: the context's error, so the caller sees a cancellation or a
// deadline, not a refusal of the use.
func policyRetryEnded(k *versionedKey, cause error) error {
	return fmt.Errorf("xkms: key %s/%s policy record not saved: %w", k.backendName, k.keyID, cause)
}

// maxPolicyRetryBackoff caps the wait between two attempts of a guarded save.
const maxPolicyRetryBackoff = 50 * time.Millisecond

// deletePolicyRecord removes k's record once its backend keys are deleted,
// so a key created again under the same tenant, backend and ID starts with
// no metadata, restrictions, counters or status of its own predecessor. It
// runs after the keys are gone: a failure before it leaves the key with its
// restrictions (a revoked key stays revoked while its material exists),
// never key material without them.
func (s *XKMSService) deletePolicyRecord(ctx context.Context, k *versionedKey) error {
	store := s.keyPolicies.load()
	if store == nil {
		return nil
	}
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()
	return store.Delete(ctx, k.tenant, k.backendName, k.keyID)
}

// maxPolicyChargeAttempts bounds how many times a policy change or a
// deletion's claim on a key's policy record is read again after another
// writer changed it between the read and the guarded save, and how many times
// a metadata read resolves a rotating key again. A use is not bounded by it:
// it retries until saved or the request ends (policyRetryWait).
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
