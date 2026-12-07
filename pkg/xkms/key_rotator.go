package xkms

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// KeyRotator rotates the keys whose rotation policy asks for automatic
// rotation. It starts no goroutine: its host calls Tick on its own schedule.
type KeyRotator struct {
	svc *XKMSService
}

// NewKeyRotator returns a rotator over svc's keys and key policies.
func NewKeyRotator(svc *XKMSService) *KeyRotator {
	return &KeyRotator{svc: svc}
}

// KeyRotatorResult is the outcome of one due key in a tick.
type KeyRotatorResult struct {
	transport.KeyRotationResult
	// TenantID is the key's tenant; empty for the system tenant.
	TenantID string
	// Retired lists the versions retired because the key holds more than
	// its policy's RetainVersions, oldest first.
	Retired []uint32
}

// KeyRotationTick is the outcome of a tick: one result per due key.
type KeyRotationTick struct {
	Results []KeyRotatorResult
	Rotated int
	Skipped int
	Failed  int
}

func (t *KeyRotationTick) add(r KeyRotatorResult) {
	t.Results = append(t.Results, r)
	switch r.State {
	case transport.KeyRotationRotated:
		t.Rotated++
	case transport.KeyRotationSkipped:
		t.Skipped++
	default:
		t.Failed++
	}
}

// Tick rotates, in every tenant, each key whose policy is enabled, asks for
// AutoRotate and whose next rotation is at or before now. A disabled or
// revoked key, a key pinned by exact name and a key holding a certificate
// are skipped with the reason, and none of their versions is retired. A due
// key is claimed with a rotation lease on the shared store before it is
// rotated, so ticks running at once, on one node or many, rotate it once; a
// failed rotation releases the lease for the next tick, and a lease never
// released expires after KeyRotationLease. A rotated key's next rotation
// then moves one interval past now by compare-and-swap, and its versions
// beyond RetainVersions, when set, are retired.
func (r *KeyRotator) Tick(ctx context.Context, now time.Time) (*KeyRotationTick, error) {
	store, err := r.svc.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	tenants, unavailable := r.tenants(ctx)
	tick := &KeyRotationTick{Results: []KeyRotatorResult{}}
	for _, result := range unavailable {
		tick.add(result)
	}
	for _, tenant := range tenants {
		records, err := store.List(ctx, tenant)
		if err != nil {
			return nil, err
		}
		certified := map[string]map[string]struct{}{}
		for _, rec := range records {
			if !rotationDue(rec.Rotation, now) {
				if result, ok := r.retainDue(ctx, store, tenant, rec, now, certified); ok {
					tick.add(result)
				}
				continue
			}
			tick.add(r.rotateDue(ctx, store, tenant, rec, now, certified))
		}
	}
	return tick, nil
}

// tenants returns the system tenant and every tenant holding a key in a
// registered backend, sorted, and a failed result for each backend that
// could not be listed; the other backends' tenants are still returned.
func (r *KeyRotator) tenants(ctx context.Context) ([]string, []KeyRotatorResult) {
	seen := map[string]struct{}{"": {}}
	var failed []KeyRotatorResult
	for _, name := range r.svc.sortedBackendNames() {
		b, err := r.svc.LookupBackend(name)
		var keys []*types.KeyAttributes
		if err == nil {
			keys, err = b.ListKeys(ctx)
		}
		if err != nil {
			failed = append(failed, KeyRotatorResult{KeyRotationResult: transport.KeyRotationResult{
				Backend: name, State: transport.KeyRotationFailed, Error: err.Error(),
			}})
			continue
		}
		for _, attrs := range keys {
			if attrs != nil {
				seen[recordTenant(attrs.TenantID)] = struct{}{}
			}
		}
	}
	tenants := make([]string, 0, len(seen))
	for t := range seen {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	return tenants, failed
}

// rotationDue reports whether rot asks for an automatic rotation by now.
func rotationDue(rot *keypolicy.Rotation, now time.Time) bool {
	return rot != nil && rot.Enabled && rot.AutoRotate && rot.IntervalSeconds > 0 && rot.NextRotation <= now.Unix()
}

// protectedKeyReason returns why the versions of keyID must be left alone by
// the rotator -- pinned by exact name or certified -- or "" when they need
// not. certified caches each backend's certified keys for one tick.
func protectedKeyReason(ctx context.Context, b Backend, backendName, keyID string, certified map[string]map[string]struct{}) (string, error) {
	if reason, pinned := pinnedKeyReason(b, keyID); pinned {
		return reason, nil
	}
	certs, ok := certified[backendName]
	if !ok {
		var err error
		if certs, err = certifiedKeys(ctx, b); err != nil {
			return "", err
		}
		certified[backendName] = certs
	}
	if _, ok := certs[keyID]; ok {
		return SkipReasonCertificate, nil
	}
	return "", nil
}

// SkipReasonNotEnabled starts the reason of a key the rotator leaves alone
// because it is disabled or revoked; the key's status follows it. A revoked
// key keeps its material for recovery, so none of its versions is rotated or
// retired.
const SkipReasonNotEnabled = "key is not enabled: "

// notEnabledReason returns the skip reason of a key whose status is not
// enabled, or "" for an enabled key.
func notEnabledReason(rec *keypolicy.Record) string {
	if status := rec.EffectiveStatus(); status != keypolicy.StatusEnabled {
		return SkipReasonNotEnabled + string(status)
	}
	return ""
}

// rotateDue rotates the due key rec names in tenant. certified caches, per
// backend, the keys holding a certificate.
func (r *KeyRotator) rotateDue(ctx context.Context, store *keypolicy.Store, tenant string, rec *keypolicy.Record, now time.Time, certified map[string]map[string]struct{}) KeyRotatorResult {
	result := KeyRotatorResult{TenantID: tenant, KeyRotationResult: transport.KeyRotationResult{Backend: rec.Backend, KeyID: rec.KeyID}}
	fail := func(err error) KeyRotatorResult {
		result.State, result.Error = transport.KeyRotationFailed, err.Error()
		return result
	}
	if reason := notEnabledReason(rec); reason != "" {
		result.State, result.Reason = transport.KeyRotationSkipped, reason
		return result
	}
	b, backendName, err := r.svc.resolveTenantBackendWithName(rec.Backend, tenant)
	if err != nil {
		return fail(err)
	}
	if reason, err := protectedKeyReason(ctx, b, backendName, rec.KeyID, certified); err != nil {
		return fail(err)
	} else if reason != "" {
		result.State, result.Reason = transport.KeyRotationSkipped, reason
		return result
	}

	claimed, retain, err := claimRotation(ctx, store, tenant, rec, now)
	if err != nil {
		return fail(err)
	}
	if claimed == nil {
		result.State, result.Reason = transport.KeyRotationSkipped, SkipReasonRotationClaimed
		return result
	}
	rotated, err := r.svc.rotateKeyOf(ctx, b, backendName, rec.KeyID, tenant)
	if err != nil {
		return fail(errors.Join(err, claimed.release(ctx, store, tenant, rec)))
	}
	result.State, result.KeyVersion = transport.KeyRotationRotated, rotated.version
	if err := settleRotation(ctx, store, tenant, rec, claimed, now); err != nil {
		result.Error = err.Error()
	}
	if retain > 0 {
		retired, err := r.svc.retireBeyond(ctx, backendName, tenant, rec.KeyID, int(retain))
		result.Retired = retired
		if err != nil {
			result.Error = err.Error()
		}
	}
	return result
}

// SkipReasonRotationClaimed says another tick claimed the key's rotation.
const SkipReasonRotationClaimed = "another tick is rotating the key"

// rotationClaim is a held rotation lease: the deadline it rotates and the owner token of this tick.
type rotationClaim struct {
	deadline  int64
	owner     string
	claimedAt time.Time
}

// claimRotation claims the rotation of the due key on the shared store and
// returns the claim and the policy's RetainVersions. The enforced deadline is
// left alone until the rotation succeeds. A nil claim means another tick holds
// the rotation or the key is no longer due.
func claimRotation(ctx context.Context, store *keypolicy.Store, tenant string, due *keypolicy.Record, now time.Time) (*rotationClaim, int32, error) {
	claim, err := leaseKey(ctx, store, tenant, due, now)
	if err != nil || claim == nil {
		return nil, 0, err
	}
	claim.deadline = due.Rotation.NextRotation
	rec, found, err := store.Load(ctx, tenant, due.Backend, due.KeyID)
	if err == nil && found && notEnabledReason(rec) == "" && rotationDue(rec.Rotation, now) && rec.Rotation.NextRotation == claim.deadline {
		return claim, rec.Rotation.RetainVersions, nil
	}
	// Another node finished this rotation, or the policy changed, since the listing.
	return nil, 0, errors.Join(err, claim.release(ctx, store, tenant, due))
}

// leaseKey takes the key's rotation lease for KeyRotationLease under a fresh
// owner. It returns nil without an error while another node holds the lease.
func leaseKey(ctx context.Context, store *keypolicy.Store, tenant string, rec *keypolicy.Record, now time.Time) (*rotationClaim, error) {
	owner := make([]byte, 16)
	if _, err := rand.Read(owner); err != nil {
		return nil, err
	}
	claim := &rotationClaim{owner: hex.EncodeToString(owner), claimedAt: time.Now()}
	ok, err := store.ClaimRotation(ctx, tenant, rec.Backend, rec.KeyID, claim.owner, now, KeyRotationLease)
	if err != nil || !ok {
		return nil, err
	}
	return claim, nil
}

// KeyRotationLease is how long a rotation lease holds: a lease a node never
// releases, because it stopped mid-rotation, expires this long after it was
// taken and the next tick after that takes it over.
const KeyRotationLease = 15 * time.Minute

// release removes the claim from the shared store.
func (c *rotationClaim) release(ctx context.Context, store *keypolicy.Store, tenant string, due *keypolicy.Record) error {
	return store.ReleaseRotation(ctx, tenant, due.Backend, due.KeyID, c.owner)
}

// settleRotation sets the deadline one interval past the tick's now, over the
// one the rotation set from the wall clock, and releases the claim. The
// deadline is written by compare-and-swap against the record it read: a
// policy another node set in between is kept, and its interval moves the
// deadline.
// settleRotationLoaded, when set by a test, runs in settleRotation after the
// policy record is read and before the new deadline is written.
var settleRotationLoaded func()

func settleRotation(ctx context.Context, store *keypolicy.Store, tenant string, due *keypolicy.Record, claim *rotationClaim, now time.Time) error {
	held, err := store.HoldsRotation(ctx, tenant, due.Backend, due.KeyID, claim.owner, now.Add(time.Since(claim.claimedAt)))
	if err == nil && !held {
		err = fmt.Errorf("rotation lease of %q expired before the deadline was moved", due.KeyID)
	}
	if err != nil {
		return err
	}
	// The lock keeps this node's own record writers out; the compare-and-swap
	// keeps a policy another node wrote since the read.
	unlock := store.Lock(tenant, due.Backend, due.KeyID)
	_, err = store.Update(ctx, tenant, due.Backend, due.KeyID, func(rec *keypolicy.Record) bool {
		if settleRotationLoaded != nil {
			settleRotationLoaded()
		}
		if rec.Rotation == nil || !rec.Rotation.AutoRotate {
			return false
		}
		rec.Rotation.NextRotation = now.Unix() + rec.Rotation.IntervalSeconds
		rec.UpdatedAt = now.Unix()
		return true
	})
	unlock()
	return errors.Join(err, claim.release(ctx, store, tenant, due))
}

// retireBeyond retires every version of keyID older than its newest retain
// versions, and returns the versions it retired, oldest first.
func (s *XKMSService) retireBeyond(ctx context.Context, backendName, tenant, keyID string, retain int) ([]uint32, error) {
	var retired []uint32
	var deleteErr error
	_, err := s.updateVersionsOf(ctx, backendName, tenant, keyID, func(k *versionedKey) (bool, error) {
		for _, n := range retirable(k.record, retain) {
			// The key material goes before the record says so, as RetireKeyVersion does.
			if attrs, ok := k.present[n]; ok {
				if err := k.backend.DeleteKey(ctx, attrs); err != nil {
					deleteErr = &ErrKeyOperation{Operation: "retire key version", KeyID: keyversion.Name(k.keyID, n), Err: err}
					break
				}
			}
			if err := k.record.Retire(n); err != nil {
				deleteErr = err
				break
			}
			retired = append(retired, n)
		}
		// Completed retirements are recorded even when a later one failed.
		return len(retired) > 0, nil
	})
	return retired, errors.Join(err, deleteErr)
}

// retirable returns the versions of rec, oldest first, that retention to
// retain versions retires: not retired, not current, beyond the newest retain.
func retirable(rec *keyversion.Record, retain int) []uint32 {
	if retain <= 0 || len(rec.Versions) <= retain {
		return nil
	}
	var out []uint32
	for _, v := range rec.Versions[:len(rec.Versions)-retain] {
		if v.State != keyversion.StateRetired && v.Number != rec.Current {
			out = append(out, v.Number)
		}
	}
	return out
}

// retainDue retires the versions of a key that is not due for rotation but
// holds more than its RetainVersions, after a manual rotation or a failed
// retirement, whether or not the policy rotates automatically. Disabled,
// revoked, pinned and certified keys are skipped with their reason. It holds
// the key's rotation lease while it retires, so nodes ticking together do not
// delete the same versions; a key whose lease another node holds is skipped
// with SkipReasonRotationClaimed for this tick. It returns false when the key
// has nothing to retire.
func (r *KeyRotator) retainDue(ctx context.Context, store *keypolicy.Store, tenant string, rec *keypolicy.Record, now time.Time, certified map[string]map[string]struct{}) (KeyRotatorResult, bool) {
	rot := rec.Rotation
	if rot == nil || !rot.Enabled || rot.RetainVersions <= 0 {
		return KeyRotatorResult{}, false
	}
	versions := r.svc.keyVersions.load()
	if versions == nil {
		return KeyRotatorResult{}, false
	}
	result := KeyRotatorResult{TenantID: tenant, KeyRotationResult: transport.KeyRotationResult{Backend: rec.Backend, KeyID: rec.KeyID}}
	b, backendName, err := r.svc.resolveTenantBackendWithName(rec.Backend, tenant)
	if err == nil {
		var vrec *keyversion.Record
		var found bool
		if vrec, found, err = versions.Load(ctx, tenant, backendName, rec.KeyID); err == nil && (!found || len(retirable(vrec, int(rot.RetainVersions))) == 0) {
			return KeyRotatorResult{}, false
		}
	}
	reason := notEnabledReason(rec)
	if err == nil && reason == "" {
		reason, err = protectedKeyReason(ctx, b, backendName, rec.KeyID, certified)
	}
	if err == nil && reason != "" {
		result.State, result.Reason = transport.KeyRotationSkipped, reason
		return result, true
	}
	var claim *rotationClaim
	if err == nil {
		claim, err = leaseKey(ctx, store, tenant, rec, now)
	}
	if err == nil && claim == nil {
		result.State, result.Reason = transport.KeyRotationSkipped, SkipReasonRotationClaimed
		return result, true
	}
	if err == nil {
		result.Retired, err = r.svc.retireBeyond(ctx, backendName, tenant, rec.KeyID, int(rot.RetainVersions))
		err = errors.Join(err, claim.release(ctx, store, tenant, rec))
	}
	result.State, result.Reason = transport.KeyRotationSkipped, SkipReasonRetentionOnly
	if err != nil {
		result.State, result.Error = transport.KeyRotationFailed, err.Error()
	}
	return result, true
}

// SkipReasonRetentionOnly is the reason of a key not due for rotation whose
// versions beyond RetainVersions a tick retired.
const SkipReasonRetentionOnly = "not due; retired versions beyond the retention"
