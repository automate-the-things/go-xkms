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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// maxRotationsPerTick bounds the keys one tenant has rotated in one tick. A
// clock that jumps forward makes many keys due at once; the rest are rotated
// on the next ticks, oldest due date first.
const maxRotationsPerTick = 100

// RotateDueKeys rotates the keys of tenant whose rotation policy sets
// auto_rotate and whose next rotation time is at or before now, and returns
// the IDs of the keys it rotated. Each due key is judged again under its
// lock and its claim (rotateIfDue), so on several nodes a due key is rotated
// once. A key that fails is reported in the joined error and does not stop
// the others. A rotation creates a version and never deletes key material.
//
// The rotation runs for no caller: it uses a context that keeps ctx's
// cancellation and none of its values, so no caller identity reaches the
// versions it records.
func (s *XKMSService) RotateDueKeys(ctx context.Context, tenant string, now time.Time) ([]string, error) {
	store, err := s.requirePolicyStore()
	if err != nil {
		return nil, err
	}
	tick, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer context.AfterFunc(ctx, cancel)()

	records, err := store.List(tick, tenant)
	if err != nil {
		return nil, err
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
	for _, listed := range due {
		if len(rotated) == maxRotationsPerTick {
			break
		}
		done, err := s.rotateIfDue(tick, tenant, listed.Backend, listed.KeyID, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("rotate %s/%s: %w", listed.Backend, listed.KeyID, err))
			continue
		}
		if done {
			rotated = append(rotated, listed.KeyID)
		}
	}
	return rotated, errors.Join(errs...)
}

// RotateAllDueKeys runs RotateDueKeys for every tenant with key-policy
// records and returns how many keys it rotated. A tenant that fails does not
// stop the others.
func (s *XKMSService) RotateAllDueKeys(ctx context.Context, now time.Time) (int, error) {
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
		rotated, err := s.RotateDueKeys(ctx, tenant, now)
		total += len(rotated)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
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
