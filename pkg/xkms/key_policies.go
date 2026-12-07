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
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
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

// refuseUnexportable refuses the export of a key whose backend record is not
// exportable, a denial by the key's own policy.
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

// admitKeyRun is admitKeyUse for an operation whose version is known only once
// it runs, such as a trial verification: run runs inside the gate, and the
// audit event names the version it used.
func (s *XKMSService) admitKeyRun(ctx context.Context, k *versionedKey, op keypolicy.Operation, use keyUse, run keyUseRun, sizes ...uint64) error {
	var known *keyUse
	if !use.trial && !use.inDecision {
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
	// No backend operation, not even a trial one, runs while no audit sink
	// is configured: its use could never be recorded.
	if s.keyUseAudit.load() == nil {
		return ErrKeyUseAuditNotConfigured
	}
	// after is the backend operation of a use whose version is known before
	// it runs: it runs only once the use's event is written and its charge
	// persisted, so a use that cannot be recorded never reaches the backend.
	var after keyUseRun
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
		if decision == nil && run != nil {
			if known != nil {
				after = run
			} else {
				var used string
				if used, opErr = run(); used != "" {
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
				}
			}
		}
		if err := s.auditKeyUse(ctx, k, op, version, outcome, reason); err != nil {
			return false, err
		}
		if decision != nil {
			after = nil
			return false, decision
		}
		return true, opErr
	}
	if s.beforeKeyGate != nil {
		s.beforeKeyGate(k)
	}
	var err error
	if store := s.keyPolicies.load(); store == nil {
		_, err = finish(nil)
	} else {
		err = s.admitKeyDecision(ctx, store, k, op, finish, admitted, sizes...)
	}
	if err != nil || after == nil {
		return err
	}
	_, err = after()
	return err
}

// admitKeyDecision is the per-key policy gate's decision for one use of k;
// finish audits the decision (running the use when allowed) and reports
// whether the use may be charged.
func (s *XKMSService) admitKeyDecision(ctx context.Context, store *keypolicy.Store, k *versionedKey, op keypolicy.Operation, finish func(decision error) (bool, error), admitted func() []bool, sizes ...uint64) error {
	if len(sizes) == 0 {
		sizes = []uint64{0}
	}
	principal := callerSubject(ctx)
	now := time.Now()

	rec, _, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return err
	}
	if !rec.Tracks() {
		_, err := finish(rec.Check(principal, op, sizes[0], now))
		return err
	}

	// Counting is one step under the record's lock: the counters are pointed
	// at the version k will use, checked and charged. A rotation moves them
	// to its new version under the same lock (keyRotated), and Material never
	// zeroes the counters of the version they count, so a use charged here is
	// never erased by a rotation publishing a newer version.
	unlock := store.Lock(k.tenant, k.backendName, k.keyID)
	defer unlock()
	if rec, _, err = store.Load(ctx, k.tenant, k.backendName, k.keyID); err != nil {
		return err
	}
	if !rec.Material(k.record.Current) {
		// k was resolved before a rotation the counters have already moved
		// past (keyRotated runs after the new version is recorded), so the
		// key is resolved again and the operation uses, and is charged to,
		// the new version.
		fresh, err := s.resolveKeySelected(ctx, k.backend, k.backendName, k.keyID, k.tenant, k.selector)
		if err != nil {
			return err
		}
		*k = *fresh
		if !rec.Material(k.record.Current) {
			return &KeyVersionMissingError{KeyID: k.keyID, Version: rec.Usage.Version}
		}
	}
	var decision error
	for _, n := range sizes {
		if decision = rec.Check(principal, op, n, now); decision != nil {
			break
		}
		rec.Use(op, n, now)
	}
	charge, err := finish(decision)
	if !charge {
		return err
	}
	if admitted != nil {
		if mask := admitted(); mask != nil {
			// Some uses were refused inside the run: each is a denial of
			// its own and is not charged, so the record is charged again,
			// from its stored state, with the admitted uses only.
			var loadErr error
			if rec, _, loadErr = store.Load(ctx, k.tenant, k.backendName, k.keyID); loadErr != nil {
				return loadErr
			}
			rec.Material(k.record.Current)
			for i, n := range sizes {
				if i < len(mask) && mask[i] {
					rec.Use(op, n, now)
				}
			}
		}
	}
	if putErr := store.Put(ctx, k.tenant, rec); putErr != nil {
		return putErr
	}
	return err
}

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

	rec, found, err := store.Load(ctx, k.tenant, k.backendName, k.keyID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if !found {
		rec.CreatedAt = now.Unix()
		rec.Owner = callerSubject(ctx)
	}
	if err := change(rec, now); err != nil {
		return nil, err
	}
	rec.UpdatedAt = now.Unix()

	if rec.Empty() {
		if err := store.Delete(ctx, k.tenant, k.backendName, k.keyID); err != nil {
			return nil, err
		}
		return rec, nil
	}
	if err := store.Put(ctx, k.tenant, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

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
