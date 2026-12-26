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
	"log/slog"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// ScheduleKeyDeletionFor marks a key in the caller's tenant pending deletion
// after window (zero is keypolicy.DefaultDeletionWindow). The key and its
// versions stay until PurgeDueKeys runs after the deletion date, and every
// operation with the key is refused meanwhile.
func (s *XKMSService) ScheduleKeyDeletionFor(ctx context.Context, backendName, keyID string, window time.Duration) (*keypolicy.Record, error) {
	if err := requireIdentity(ctx, "schedule key deletion for"); err != nil {
		return nil, err
	}
	return s.scheduleKeyDeletionIn(ctx, backendName, keyID, window)
}

func (s *XKMSService) scheduleKeyDeletionIn(ctx context.Context, backendName, keyID string, window time.Duration) (*keypolicy.Record, error) {
	if keyID == "" {
		return nil, ErrInvalidKeyID
	}
	k, err := s.resolveKeyIn(ctx, backendName, keyID)
	if err != nil {
		return nil, err
	}
	if testHookBeforeKeyMaterialDelete != nil {
		testHookBeforeKeyMaterialDelete()
	}
	// Deletion protection is checked against the record the schedule is
	// saved over, so protection enabled by another writer in between fails
	// the swap and is seen on the next read. Scheduling deletes no key
	// material, so a version retirement's live claim does not refuse it.
	return s.updatePolicyRecordWith(ctx, k, policyUpdate{resolved: true, keepClaim: true}, func(rec *keypolicy.Record, now time.Time) error {
		if rec.DeletionProtection {
			return &KeyDeletionProtectedError{KeyID: k.keyID}
		}
		return rec.ScheduleDeletion(window, now)
	})
}

// CancelKeyDeletionFor returns a key pending deletion in the caller's tenant to
// the state it had before the deletion was scheduled.
func (s *XKMSService) CancelKeyDeletionFor(ctx context.Context, backendName, keyID string) (*keypolicy.Record, error) {
	if err := requireIdentity(ctx, "cancel key deletion for"); err != nil {
		return nil, err
	}
	return s.cancelKeyDeletionIn(ctx, backendName, keyID)
}

func (s *XKMSService) cancelKeyDeletionIn(ctx context.Context, backendName, keyID string) (*keypolicy.Record, error) {
	if keyID == "" {
		return nil, ErrInvalidKeyID
	}
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	k, err := s.resolveKeyIn(ctx, backendName, keyID)
	if err != nil {
		return nil, err
	}
	release, err := store.Claim(ctx, k.tenant, k.backendName, k.keyID, time.Now())
	if err != nil {
		return nil, err
	}
	defer release()
	return s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		return rec.CancelDeletion(now)
	})
}

// maxDeletionWindowSeconds is the largest deletion window, in seconds, a
// time.Duration holds; a larger one would wrap.
const maxDeletionWindowSeconds = int64(math.MaxInt64 / int64(time.Second))

// ScheduleKeyDeletion schedules a key for deletion after the request's
// window, the default window when it is 0; a window over
// maxDeletionWindowSeconds is refused.
func (s *XKMSService) ScheduleKeyDeletion(ctx context.Context, req *transport.ScheduleKeyDeletionRequest) (*transport.KeyDeletionResponse, error) {
	if err := requireIdentity(ctx, "schedule key deletion"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil schedule key deletion request"}
	}
	if req.WindowSeconds < 0 {
		return nil, &InvalidKeyPolicyError{Field: "window_seconds", Reason: "negative"}
	}
	if req.WindowSeconds > maxDeletionWindowSeconds {
		return nil, &InvalidKeyPolicyError{Field: "window_seconds", Reason: "over " + strconv.FormatInt(maxDeletionWindowSeconds, 10)}
	}
	rec, err := s.scheduleKeyDeletionIn(ctx, req.Backend, req.KeyID, time.Duration(req.WindowSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	return keyDeletionResponseOf(req.KeyID, rec), nil
}

// CancelKeyDeletion takes a key out of pending deletion; it returns to the
// state it had before the deletion was scheduled.
func (s *XKMSService) CancelKeyDeletion(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyDeletionResponse, error) {
	if err := requireIdentity(ctx, "cancel key deletion"); err != nil {
		return nil, err
	}
	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil cancel key deletion request"}
	}
	rec, err := s.cancelKeyDeletionIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	return keyDeletionResponseOf(req.KeyID, rec), nil
}

func keyDeletionResponseOf(keyID string, rec *keypolicy.Record) *transport.KeyDeletionResponse {
	return &transport.KeyDeletionResponse{
		KeyID:        keyID,
		Status:       keyStatusOf[rec.EffectiveStatus()],
		DeletionDate: rec.DeletionDate,
		Timestamp:    time.Now().Unix(),
	}
}

// PurgeDueKeys deletes every key of tenant whose deletion date has passed at
// now, with all its versions and its record, and returns the purged key IDs.
// The host calls it on a tick.
func (s *XKMSService) PurgeDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, error) {
	if err := requireIdentity(ctx, "purge due keys"); err != nil {
		return nil, err
	}
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	records, err := store.List(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var purged []string
	var errs []error
	for _, listed := range records {
		if !listed.PurgeDue(now) {
			continue
		}
		if s.purgeListedHook != nil {
			s.purgeListedHook(listed.KeyID)
		}
		done, err := s.purgeIfDue(ctx, store, tenant, listed.Backend, listed.KeyID, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("purge %s/%s: %w", listed.Backend, listed.KeyID, err))
			continue
		}
		if done {
			purged = append(purged, listed.KeyID)
		}
	}
	return purged, errors.Join(errs...)
}

// purgeIfDue destroys one key under its record's lock when the reloaded record is still due.
func (s *XKMSService) purgeIfDue(ctx context.Context, store *keypolicy.Store, tenant, backend, keyID string, now time.Time) (bool, error) {
	// Lock order: deletion claim, then version lock, then policy lock, as rotation takes them.
	release, err := store.Claim(ctx, tenant, backend, keyID, time.Now())
	if errors.Is(err, keypolicy.ErrDeletionInProgress) {
		slog.Default().Info("key purge skipped: another purge or cancellation holds the key",
			slog.String("tenant", tenant), slog.String("backend", backend), slog.String("key_id", keyID))
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer release()
	if versions := s.keyVersions.load(); versions != nil {
		unlock := versions.Lock(tenant, backend, keyID)
		defer unlock()
	}
	unlock := store.Lock(tenant, backend, keyID)
	defer unlock()

	rec, found, err := store.Load(ctx, tenant, backend, keyID)
	if err != nil {
		return false, err
	}
	// A key protected while it waited out its window keeps its material
	// until the protection is cleared and the deletion cancelled.
	if !found || !rec.PurgeDue(now) || rec.DeletionProtection {
		return false, nil
	}
	if s.purgeDueHook != nil {
		s.purgeDueHook(keyID)
	}
	k, err := s.resolveKeyInTenant(ctx, backend, tenant, keyID)
	if errors.Is(err, ErrKeyNotFound) {
		if versions := s.keyVersions.load(); versions != nil {
			if err := versions.Delete(ctx, tenant, backend, keyID); err != nil {
				return false, err
			}
		}
		return true, store.Delete(ctx, tenant, backend, keyID)
	}
	if err != nil {
		return false, err
	}
	// The version lock serializes rotations in this process only. The
	// rotation claim keeps a rotation on any other node from creating the
	// next version's backend key while its versions are listed and
	// removed; a rotation in flight makes the purge fail with a
	// *keyversion.VersionConflictError, and the next run purges the key.
	if versions := s.keyVersions.load(); versions != nil {
		var read *keyversion.Record
		if k.stored {
			snapshot := *k.record
			snapshot.Versions = slices.Clone(k.record.Versions)
			read = &snapshot
		}
		token, _, err := versions.Claim(ctx, tenant, k.backendName, keyID, read)
		if err != nil {
			return false, err
		}
		defer func() {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimReleaseTimeout)
			defer cancel()
			_ = versions.Release(rctx, tenant, k.backendName, keyID, token)
		}()
		// Listed again under the claim: a rotation whose claim expired
		// may have left a key of a version it never recorded.
		if k, err = s.resolveKeyInTenant(ctx, backend, tenant, keyID); err != nil {
			return false, err
		}
	}
	if err := s.deleteVersionsLocked(ctx, k); err != nil {
		return false, err
	}
	if err := store.Delete(ctx, tenant, k.backendName, k.keyID); err != nil {
		return false, err
	}
	decrementKeysTotal(k.backendName)
	return true, nil
}

// PurgeAllDueKeys runs PurgeDueKeys for every tenant holding a policy
// record and returns how many keys it purged; one tenant's failure does not
// stop the others.
func (s *XKMSService) PurgeAllDueKeys(ctx context.Context, now time.Time) (int, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return 0, err
	}
	tenants, err := store.Tenants(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	var errs []error
	for _, tenant := range tenants {
		purged, err := s.PurgeDueKeys(ctx, tenant, now)
		total += len(purged)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}

// RunKeyPurge calls PurgeAllDueKeys at the time of each tick until ctx ends.
func (s *XKMSService) RunKeyPurge(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			purged, err := s.PurgeAllDueKeys(sweepContext(ctx), now)
			if errors.Is(err, ErrKeyPoliciesNotConfigured) {
				continue
			}
			if err != nil {
				slog.Default().Warn("key purge failed", slog.Int("purged", purged), slog.Any("error", err))
			} else if purged > 0 {
				slog.Default().Info("purged keys past their deletion date", slog.Int("purged", purged))
			}
		}
	}
}
