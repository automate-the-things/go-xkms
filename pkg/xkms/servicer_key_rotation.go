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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// maxRotationsPerTick bounds the keys one tenant has rotated in one tick. A
// clock that jumps forward makes many keys due at once; the rest are rotated
// on the next ticks.
const maxRotationsPerTick = 100

const (
	// auditActorScheduler is the subject of the audit events the rotation
	// scheduler records: it acts for no caller.
	auditActorScheduler = "scheduler"

	// auditActionScheduledRotation is the audit action of a scheduled
	// rotation, and of its failure.
	auditActionScheduledRotation = "keys:rotate:scheduled"

	// auditActionRetainVersions is the audit action of disabling the
	// versions a scheduled rotation leaves beyond retain_versions.
	auditActionRetainVersions = "keys:versions:retain"
)

// RotateDueKeys rotates the keys of tenant whose rotation policy sets
// auto_rotate and whose next rotation time is at or before now, and returns
// the IDs of the keys it rotated. Each due key is judged again under its
// lock and its claim (rotateIfDue), so on several nodes a due key is rotated
// once. A key that fails is reported in the joined error and does not stop
// the others. A rotation creates a version and never deletes key material;
// after it, the versions beyond the policy's retain_versions are disabled.
//
// The rotation runs for no caller: it uses a context that keeps ctx's
// cancellation and none of its values, so no caller identity reaches the
// versions it records.
func (s *XKMSService) RotateDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, error) {
	rotated, _, err := s.rotateDueKeys(ctx, tenant, now)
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
		return nil, 0, err
	}
	var rotated []string
	var errs []error
	overdue := 0
	for _, listed := range records {
		if !rotationDue(listed, now) {
			continue
		}
		if len(rotated) == maxRotationsPerTick {
			overdue++
			continue
		}
		done, err := s.rotateScheduled(tick, tenant, listed.Backend, listed.KeyID, now)
		if done {
			rotated = append(rotated, listed.KeyID)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rotate %s/%s: %w", listed.Backend, listed.KeyID, err))
			if !done {
				overdue++
			}
		}
	}
	return rotated, overdue, errors.Join(errs...)
}

// rotateScheduled rotates one due key (rotateIfDue), disables the versions
// its policy no longer retains, and audits both, and the failure of either,
// with the actor "scheduler". It reports whether the key was rotated: a
// rotation that succeeded is reported even when what follows it fails.
func (s *XKMSService) rotateScheduled(ctx context.Context, tenant, backendName, keyID string, now time.Time) (bool, error) {
	version, err := s.rotateVersionIfDue(ctx, tenant, backendName, keyID, now)
	if err != nil {
		return false, errors.Join(err, s.auditScheduler(ctx, auditActionScheduledRotation, tenant, backendName, keyID, err, nil))
	}
	if version == 0 {
		return false, nil
	}
	if err := s.auditScheduler(ctx, auditActionScheduledRotation, tenant, backendName, keyID, nil,
		map[string]string{"version": strconv.FormatUint(uint64(version), 10)}); err != nil {
		return true, err
	}
	disabled, err := s.retainVersions(ctx, tenant, backendName, keyID)
	if err != nil {
		return true, errors.Join(err, s.auditScheduler(ctx, auditActionRetainVersions, tenant, backendName, keyID, err, nil))
	}
	if len(disabled) == 0 {
		return true, nil
	}
	versions := make([]string, len(disabled))
	for i, n := range disabled {
		versions[i] = strconv.FormatUint(uint64(n), 10)
	}
	return true, s.auditScheduler(ctx, auditActionRetainVersions, tenant, backendName, keyID, nil,
		map[string]string{"versions": strings.Join(versions, ",")})
}

// retainVersions disables the enabled versions of keyID that are older than
// the newest retain_versions of its rotation policy, and returns them. 0
// retains every version. A version is disabled, never retired: its key
// material is kept, and a person can enable it again. The change is made
// under the key's lock and written only while the record is the one read.
func (s *XKMSService) retainVersions(ctx context.Context, tenant, backendName, keyID string) ([]uint32, error) {
	var disabled []uint32
	_, err := s.updateTenantVersionsThen(ctx, tenant, backendName, keyID, func(k *versionedKey) (bool, error) {
		rec, err := s.loadPolicyRecord(ctx, k)
		if err != nil {
			return false, err
		}
		disabled = versionsBeyond(k.record, rec.Rotation, k.record.Current)
		for _, n := range disabled {
			if _, err := k.record.SetState(n, keyversion.StateDisabled); err != nil {
				return false, err
			}
		}
		return len(disabled) > 0, nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return disabled, nil
}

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
// allowed when failure is nil, denied with the failure otherwise. The event
// names the key's tenant in its details, as the tick carries no identity.
// A sink that fails the emit is returned.
func (s *XKMSService) auditScheduler(ctx context.Context, action, tenant, backendName, keyID string, failure error, details map[string]string) error {
	event := &audit.Event{
		Timestamp: time.Now(),
		Subject:   auditActorScheduler,
		Action:    action,
		Resource:  "keys/" + backendName + "/" + keyID,
		Outcome:   audit.OutcomeAllow,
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
// left unrotated.
func (s *XKMSService) RotateAllDueKeys(ctx context.Context, now time.Time) (int, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return 0, err
	}
	tenants, err := store.Tenants(ctx)
	if err != nil {
		return 0, err
	}
	total, overdue := 0, 0
	var errs []error
	for _, tenant := range tenants {
		rotated, left, err := s.rotateDueKeys(ctx, tenant, now)
		total += len(rotated)
		overdue += left
		if err != nil {
			errs = append(errs, err)
		}
	}
	metrics.SetKeysRotationOverdue(float64(overdue))
	return total, errors.Join(errs...)
}

// RunKeyRotation rotates the due keys of every tenant on each tick until ctx
// is done. A service without a key-policy store has no rotation policies, so
// its ticks do nothing.
func (s *XKMSService) RunKeyRotation(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			rotated, err := s.RotateAllDueKeys(ctx, now)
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
