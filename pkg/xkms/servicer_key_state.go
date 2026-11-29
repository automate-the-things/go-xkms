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
	"log/slog"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// ScheduleKeyDeletion marks a key in the caller's tenant pending deletion
// after window (zero is keypolicy.DefaultDeletionWindow). The key and its
// versions stay until PurgeDueKeys runs after the deletion date, and every
// operation with the key is refused meanwhile.
func (s *XKMSService) ScheduleKeyDeletion(ctx context.Context, backendName, keyID string, window time.Duration) (*keypolicy.Record, error) {
	if keyID == "" {
		return nil, ErrInvalidKeyID
	}
	k, err := s.resolveKeyIn(ctx, backendName, scopedTenantIDFromContext(ctx), keyID)
	if err != nil {
		return nil, err
	}
	return s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		return rec.ScheduleDeletion(window, now)
	})
}

// CancelKeyDeletion returns a key pending deletion in the caller's tenant to
// disabled; an operator enables it again with UpdateKeyStatus.
func (s *XKMSService) CancelKeyDeletion(ctx context.Context, backendName, keyID string) (*keypolicy.Record, error) {
	if keyID == "" {
		return nil, ErrInvalidKeyID
	}
	k, err := s.resolveKeyIn(ctx, backendName, scopedTenantIDFromContext(ctx), keyID)
	if err != nil {
		return nil, err
	}
	return s.updatePolicyRecord(ctx, k, func(rec *keypolicy.Record, now time.Time) error {
		return rec.CancelDeletion(now)
	})
}

// PurgeDueKeys deletes every key of tenant whose deletion date has passed at
// now, with all its versions and its record, and returns the purged key IDs.
// The host calls it on a tick.
func (s *XKMSService) PurgeDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	records, err := store.List(ctx, tenant)
	if err != nil {
		return nil, err
	}
	var purged []string
	for _, rec := range records {
		if !rec.PurgeDue(now) {
			continue
		}
		k, err := s.resolveKeyIn(ctx, rec.Backend, tenant, rec.KeyID)
		if errors.Is(err, ErrKeyNotFound) {
			if err := store.Delete(ctx, tenant, rec.Backend, rec.KeyID); err != nil {
				return purged, err
			}
			purged = append(purged, rec.KeyID)
			continue
		}
		if err != nil {
			return purged, err
		}
		if err := s.deleteAllVersions(ctx, k); err != nil {
			return purged, err
		}
		if err := s.deletePolicyRecord(ctx, k); err != nil {
			return purged, err
		}
		decrementKeysTotal(k.backendName)
		purged = append(purged, rec.KeyID)
	}
	return purged, nil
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
			purged, err := s.PurgeAllDueKeys(ctx, now)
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
