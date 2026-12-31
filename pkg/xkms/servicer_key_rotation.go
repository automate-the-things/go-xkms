// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// maxRotationsPerTick bounds the keys one tenant has rotated in one tick. A
// clock that jumps forward makes many keys due at once; the rest are rotated
// on the next ticks, oldest due date first.
const maxRotationsPerTick = 100

// maxRotationTickLead is how far a tick may run ahead of the process clock.
// A rotation is recorded as created no earlier than its tick, so a tick far
// ahead would keep every key it rotated from its next rotation until then.
const maxRotationTickLead = time.Minute

const (
	// auditActorScheduler is the subject of the audit events the rotation
	// scheduler records: it acts for no caller.
	auditActorScheduler = "scheduler"

	// auditActionScheduledRotation is the audit action of a scheduled
	// rotation, and of its failure.
	auditActionScheduledRotation = "keys:rotate:scheduled"

	// auditActionScheduledSkip is the audit action of a due key the
	// scheduler skips, pinned or certified, with the reason.
	auditActionScheduledSkip = "keys:rotate:scheduled:skip"

	// auditActionRetainVersions is the audit action of disabling the
	// versions a scheduled rotation leaves beyond retain_versions.
	auditActionRetainVersions = "keys:versions:retain"
)

// RotationTickAheadError reports a tick of the rotation scheduler that runs
// more than one minute ahead of the process clock. The tick judged no key.
type RotationTickAheadError struct {
	// Tick is the time the host asked the scheduler to rotate at.
	Tick time.Time

	// Clock is the process clock's time when the tick was refused.
	Clock time.Time
}

func (e *RotationTickAheadError) Error() string {
	return fmt.Sprintf("rotation tick %s is more than %s ahead of the process clock %s",
		e.Tick.UTC().Format(time.RFC3339Nano), maxRotationTickLead, e.Clock.UTC().Format(time.RFC3339Nano))
}

// processNow returns the process clock's time.
func (s *XKMSService) processNow() time.Time {
	if s.processClock != nil {
		return s.processClock()
	}
	return time.Now()
}

// rotationTick returns the tick now to judge keys at, or a
// *RotationTickAheadError when it runs more than maxRotationTickLead ahead of
// the process clock. The returned time has no monotonic reading: due dates
// are wall-clock times, so the tick is compared by its wall clock too, and a
// tick taken before the clock was set back is refused.
func (s *XKMSService) rotationTick(now time.Time) (time.Time, error) {
	tick, clock := now.Round(0), s.processNow().Round(0)
	if tick.After(clock.Add(maxRotationTickLead)) {
		return time.Time{}, &RotationTickAheadError{Tick: tick, Clock: clock}
	}
	return tick, nil
}

// RotateDueKeys rotates the keys of tenant whose rotation policy sets
// auto_rotate and whose next rotation time is at or before now, and returns
// the IDs of the keys it rotated. Each due key is judged again under its
// lock and its claim (rotateIfDue), so on several nodes a due key is rotated
// once. A key that fails is reported in the joined error and does not stop
// the others. A rotation creates a version and never deletes key material;
// after it, the versions beyond the policy's retain_versions are disabled.
// A now more than one minute ahead of the process clock is refused with a
// *RotationTickAheadError before a key is judged.
//
// The rotation runs for no caller: it uses a context that keeps ctx's
// cancellation and none of its values, so no caller identity reaches the
// versions it records.
func (s *XKMSService) RotateDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, error) {
	if err := requireIdentity(ctx, "rotate due keys"); err != nil {
		return nil, err
	}
	tick, err := s.rotationTick(now)
	if err != nil {
		return nil, err
	}
	rotated, _, err := s.rotateDueKeys(ctx, tenant, tick)
	return rotated, err
}

// rotateDueKeys is RotateDueKeys, and also returns how many due keys the
// tick left unrotated: those that failed and those past the per-tick limit.
// A key that another node rotated first is not overdue.
func (s *XKMSService) rotateDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, int, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, 0, err
	}
	tick, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	records, err := store.List(tick, tenant)
	if err != nil {
		return nil, 0, &tenantScanError{Tenant: tenant, Err: err}
	}
	// The oldest due dates go first: List orders by backend and key ID, so
	// a limited tick taken in that order would rotate the same leading keys
	// on every tick when their interval is shorter than the tick and never
	// reach the last ones.
	due := slices.DeleteFunc(records, func(rec *keypolicy.Record) bool { return !rotationDue(rec, now) })
	slices.SortStableFunc(due, func(a, b *keypolicy.Record) int {
		return cmp.Compare(a.Rotation.NextRotation, b.Rotation.NextRotation)
	})
	var rotated []string
	var errs []error
	overdue := 0
	for _, listed := range due {
		if len(rotated) == maxRotationsPerTick {
			overdue++
			continue
		}
		done, err := s.rotateScheduled(tick, tenant, listed.Backend, listed.KeyID, now)
		if done.rotated {
			rotated = append(rotated, listed.KeyID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rotate %s/%s of tenant %q: %w", listed.Backend, listed.KeyID, recordTenant(tenant), err))
		}
		// The gauge counts the rotation backlog: a key left due. A key
		// rotated or skipped whose audit failed is no longer due (#3383).
		if !done.settled {
			overdue++
		}
	}
	return rotated, overdue, errors.Join(errs...)
}

// scheduledOutcome is what one due key's scheduled rotation did, apart from
// the delivery of its audit events.
type scheduledOutcome struct {
	// rotated is whether the key was rotated.
	rotated bool

	// settled is whether the key is no longer due: rotated, skipped, or
	// found rotated or not due by the time it was judged. A key whose
	// rotation failed is not settled, and stays overdue.
	settled bool
}

// rotateScheduled rotates one due key (rotateIfDue), with the versions its
// policy no longer retains disabled in the same write, and audits both, a
// skip and a failure, with the actor "scheduler". A rotation and its
// disables are audited before they are committed, and an audit that fails
// leaves the key unrotated and due (#3383); a skip is audited after it. Its
// outcome reports what was done to the key whatever became of the audit: a
// skip that succeeded is reported even when its audit fails, and the error
// then is the audit's.
func (s *XKMSService) rotateScheduled(ctx context.Context, tenant, backendName, keyID string, now time.Time) (scheduledOutcome, error) {
	done, err := s.rotateVersionIfDue(ctx, tenant, backendName, keyID, now)
	if err != nil {
		return scheduledOutcome{settled: done.settled}, errors.Join(err, s.auditScheduler(ctx, auditActionScheduledRotation, tenant, backendName, keyID, err, nil))
	}
	if done.skipped != "" {
		return scheduledOutcome{settled: true}, s.auditScheduler(ctx, auditActionScheduledSkip, tenant, backendName, keyID, nil,
			map[string]string{"reason": done.skipped})
	}
	if done.version == 0 {
		return scheduledOutcome{settled: true}, nil
	}
	// The rotation and its disables were audited before they were
	// committed (rotateVersionIfDue).
	return scheduledOutcome{rotated: true, settled: true}, nil
}

// auditScheduledRotation records the scheduler's rotation of keyID to
// version and the versions it disables, before the write that commits
// them: a failure to record either is returned, and the write is not made.
func (s *XKMSService) auditScheduledRotation(ctx context.Context, tenant, backendName, keyID string, version uint32, disabled []uint32) error {
	if err := s.auditScheduler(ctx, auditActionScheduledRotation, tenant, backendName, keyID, nil,
		map[string]string{"version": strconv.FormatUint(uint64(version), 10)}); err != nil {
		return err
	}
	if len(disabled) == 0 {
		return nil
	}
	versions := make([]string, len(disabled))
	for i, n := range disabled {
		versions[i] = strconv.FormatUint(uint64(n), 10)
	}
	return s.auditScheduler(ctx, auditActionRetainVersions, tenant, backendName, keyID, nil,
		map[string]string{"versions": strings.Join(versions, ",")})
}

// retainVersions disables the enabled versions of keyID that are older than
// the newest retain_versions of its rotation policy, and returns them. 0
// retains every version. A version is disabled, never retired: its key
// material is kept, and a person can enable it again. The change is made
// under the key's lock and written only while the record is the one read.
// versionsBeyond returns the enabled versions of rec older than the newest
// RetainVersions of policy r, nil when r retains every version. The newest
// versions are counted back from the current one, whatever their state.
// versionsBeyond returns the enabled versions of rec that policy r no longer
// retains once version newest is committed, nil when r retains every
// version. The retained versions are the newest RetainVersions entries of
// the record numbered at or below newest, whatever their state; versions
// above newest are newer still and never disabled. The entries are counted,
// not the numbers between them: a rotation whose claim was taken over leaves
// its reserved number unused, and that gap does not shrink the window.
func versionsBeyond(rec *keyversion.Record, r *keypolicy.Rotation, newest uint32) []uint32 {
	if r == nil || r.RetainVersions <= 0 {
		return nil
	}
	var older []keyversion.Version
	for _, v := range rec.Versions {
		if v.Number <= newest {
			older = append(older, v)
		}
	}
	if len(older) <= int(r.RetainVersions) {
		return nil
	}
	var out []uint32
	for _, v := range older[:len(older)-int(r.RetainVersions)] {
		if v.State == keyversion.StateEnabled {
			out = append(out, v.Number)
		}
	}
	return out
}

// auditScheduler records an audit event of the rotation scheduler on keyID:
// allowed when failure is nil, denied with the failure otherwise. The tick
// carries no identity, so the event is recorded under the key's tenant
// explicitly, and names it in its details too.
// A sink that fails the emit is returned.
func (s *XKMSService) auditScheduler(ctx context.Context, action, tenant, backendName, keyID string, failure error, details map[string]string) error {
	event := &audit.Event{
		Timestamp: time.Now(),
		Subject:   auditActorScheduler,
		Action:    action,
		Resource:  "keys/" + backendName + "/" + keyID,
		Outcome:   audit.OutcomeAllow,
		TenantID:  tenant,
		Details: map[string]string{
			"layer": "service", "backend": backendName, "key_id": keyID, "target_tenant": recordTenant(tenant),
		},
	}
	for k, v := range details {
		event.Details[k] = v
	}
	if failure != nil {
		event.Outcome = audit.OutcomeDeny
		event.Details["error"] = failure.Error()
	}
	return audit.Emit(ctx, s.auditLogger, event)
}

// RotateAllDueKeys runs RotateDueKeys for every tenant with key-policy
// records and returns how many keys it rotated. A tenant that fails does not
// stop the others. It sets the overdue-keys metric to the due keys the tick
// left unrotated, once it has scanned every tenant: a tick whose scan of a
// tenant failed counted none of that tenant's due keys, so it leaves the
// metric at the last complete tick's count rather than publish a backlog
// that may have cleared only because it was not seen.
// tenantScanError is a failure to list a tenant's key-policy records: the
// tick saw none of that tenant's due keys.
type tenantScanError struct {
	Tenant string
	Err    error
}

func (e *tenantScanError) Error() string {
	return fmt.Sprintf("list the key policies of tenant %q: %v", recordTenant(e.Tenant), e.Err)
}

func (e *tenantScanError) Unwrap() error { return e.Err }

// RotateAllDueKeys refuses a now more than one minute ahead of the process
// clock with a *RotationTickAheadError: it then judges no key of any tenant
// and leaves the overdue-keys metric at the last complete tick's count.
//
// It acts on every tenant, so it needs platform scope: a context with no
// identity is refused with auth.ErrUnauthenticated and a tenant caller with
// the tenant binding's refusal, before anything is read.
func (s *XKMSService) RotateAllDueKeys(ctx context.Context, now time.Time) (int, error) {
	if err := requirePlatformScope(ctx, "rotate all due keys", ""); err != nil {
		return 0, err
	}
	store, err := s.requirePolicyStore()
	if err != nil {
		return 0, err
	}
	tick, err := s.rotationTick(now)
	if err != nil {
		return 0, err
	}
	tenants, err := store.Tenants(ctx)
	if err != nil {
		return 0, err
	}
	total, overdue, complete := 0, 0, true
	var errs []error
	for _, tenant := range tenants {
		rotated, left, err := s.rotateDueKeys(ctx, tenant, tick)
		total += len(rotated)
		overdue += left
		if err != nil {
			errs = append(errs, err)
			var scan *tenantScanError
			if errors.As(err, &scan) {
				complete = false
			}
		}
	}
	if complete {
		metrics.SetKeysRotationOverdue(float64(overdue))
	}
	return total, errors.Join(errs...)
}

// sweepSubject names the identity the scheduled key sweeps run as.
const sweepSubject = "xkms-key-scheduler"

// sweepContext binds the platform identity the scheduled key sweeps run as:
// the sweeps act for the platform over every tenant, and each per-tenant
// call checks its caller like any other. An identity already on ctx is
// kept.
func sweepContext(ctx context.Context) context.Context {
	if auth.GetIdentity(ctx) != nil {
		return ctx
	}
	return auth.WithIdentity(ctx, &auth.Identity{Subject: sweepSubject, TenantID: qrdbsdk.SystemTenantID})
}

// RunKeyRotation rotates the due keys of every tenant on each tick until ctx
// is done or the host closes ticks. A service without a key-policy store has
// no rotation policies, so its ticks do nothing.
func (s *XKMSService) RunKeyRotation(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case now, ok := <-ticks:
			// A closed channel yields at once on every receive: without
			// this the loop would scan the stores continuously.
			if !ok {
				return
			}
			rotated, err := s.RotateAllDueKeys(sweepContext(ctx), now)
			if errors.Is(err, ErrKeyPoliciesNotConfigured) {
				continue
			}
			if err != nil {
				slog.Default().Warn("scheduled key rotation failed", slog.Int("rotated", rotated), slog.Any("error", err))
			} else if rotated > 0 {
				slog.Default().Info("rotated keys past their rotation date", slog.Int("rotated", rotated))
			}
		}
	}
}
