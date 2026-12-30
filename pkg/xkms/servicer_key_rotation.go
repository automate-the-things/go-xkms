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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// maxRotationsPerTick bounds the keys one tenant has rotated in one tick. A
// clock that jumps forward makes many keys due at once; the rest are rotated
// on the next ticks.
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
	if err := requireIdentity(ctx, "rotate due keys"); err != nil {
		return nil, err
	}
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
	var rotated []string
	var errs []error
	for _, listed := range records {
		if len(rotated) == maxRotationsPerTick {
			break
		}
		if !rotationDue(listed, now) {
			continue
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
// is done. A service without a key-policy store has no rotation policies, so
// its ticks do nothing.
func (s *XKMSService) RunKeyRotation(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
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
