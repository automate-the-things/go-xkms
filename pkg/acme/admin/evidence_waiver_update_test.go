//go:build codec_json

// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// swappingTenants is a tenant record store that runs before ahead of each
// CompareAndSwap, which fails when before does.
type swappingTenants struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	before func() error
}

func (d *swappingTenants) CompareAndSwap(ctx context.Context, expected, next *entities.Tenant) (bool, error) {
	if err := d.before(); err != nil {
		return false, err
	}
	return d.GenericDAO.CompareAndSwap(ctx, expected, next)
}

// renamingTenants is a tenant service that fails the renames to a name that
// has an error in errs, after making the ones in applied.
type renamingTenants struct {
	*fakeTenantServicer
	errs    map[string]error
	applied map[string]bool
	names   []string
}

func (r *renamingTenants) UpdateTenant(ctx context.Context, id string, patch qrdbsdk.TenantPatch) (*qrdbsdk.ServiceTenantInfo, error) {
	r.names = append(r.names, patch.Name)
	if err := errors.Join(ctx.Err(), r.errs[patch.Name]); err != nil {
		if r.applied[patch.Name] {
			_, _ = r.fakeTenantServicer.UpdateTenant(ctx, id, patch)
		}
		return nil, err
	}
	return r.fakeTenantServicer.UpdateTenant(ctx, id, patch)
}

// newRenamingSetup is newWaiverSetup over a renamingTenants.
func newRenamingSetup(t *testing.T, grants ...string) (*waiverSetup, *renamingTenants) {
	t.Helper()
	w := newWaiverSetup(t, grants...)
	fake, ok := w.service.tenantSvc.(*fakeTenantServicer)
	require.True(t, ok)
	names := &renamingTenants{fakeTenantServicer: fake, errs: map[string]error{}, applied: map[string]bool{}}
	w.service.SetTenantService(names)
	return w, names
}

func canonicalName(t *testing.T, w *waiverSetup) string {
	t.Helper()
	tenant, err := w.service.tenantSvc.GetTenant(context.Background(), waivedTenant)
	require.NoError(t, err)
	return tenant.Name
}

func requireNotStoredRecord(t *testing.T, w *waiverSetup, cause error) {
	t.Helper()
	failed := waiverRecord(false, true)
	failed.result = audit.ResultFailure
	require.Len(t, w.trail.records, 2)
	assert.Equal(t, waiverRecord(false, true), w.trail.records[0])
	reason, ok := w.trail.records[1].details["reason"].(string)
	require.True(t, ok)
	assert.Contains(t, reason, cause.Error())
	delete(w.trail.records[1].details, "reason")
	assert.Equal(t, failed, w.trail.records[1])
}

// A combined rename and waiver change that is refused or cannot be recorded
// writes nothing at all.
func TestEvidenceWaiver_RefusedUpdateNeverRenames(t *testing.T) {
	t.Run("without the permission", func(t *testing.T) {
		w, names := newRenamingSetup(t)
		require.Error(t, w.set(true))
		assert.Empty(t, names.names)
		assert.Equal(t, "Waiver", canonicalName(t, w))
	})
	t.Run("unrecorded", func(t *testing.T) {
		w, names := newRenamingSetup(t, waivePermission)
		errTrail := errors.New("test: audit trail is down")
		w.trail.errs = map[audit.Result]error{audit.ResultSuccess: errTrail}
		require.ErrorIs(t, w.set(true), errTrail)
		assert.Empty(t, names.names)
		assert.Equal(t, "Waiver", canonicalName(t, w))
	})
	t.Run("of a tenant whose record is deleted", func(t *testing.T) {
		w, names := newRenamingSetup(t, waivePermission)
		tenant := w.stored(t)
		tenant.Status = entities.TenantStatusDeleted
		require.NoError(t, w.service.tenantDAO.Save(w.ctx, tenant))
		require.ErrorIs(t, w.set(true), ErrTenantDeleted)
		assert.Empty(t, names.names)
		assert.Empty(t, w.trail.records)
	})
	t.Run("of a tenant that does not exist", func(t *testing.T) {
		w, names := newRenamingSetup(t, waivePermission)
		require.NoError(t, names.DeleteTenant(w.ctx, waivedTenant))
		require.ErrorIs(t, w.set(true), ErrTenantNotFound)
		assert.Empty(t, w.trail.records, "no change of a missing tenant is recorded")
	})
}

func TestEvidenceWaiver_UnstoredUpdateChangesNothing(t *testing.T) {
	errStore := errors.New("test: store is down")

	t.Run("when the settings write fails", func(t *testing.T) {
		w, _ := newRenamingSetup(t, waivePermission)
		w.service.tenantDAO = &swappingTenants{w.service.tenantDAO, func() error { return errStore }}

		require.ErrorContains(t, w.set(true), errStore.Error())

		assert.Equal(t, "Waiver", canonicalName(t, w))
		assert.Equal(t, "Waiver", w.stored(t).Name)
		assert.False(t, waivesEvidence(w.stored(t).Settings))
		requireNotStoredRecord(t, w, errStore)
	})

	t.Run("when the caller hung up", func(t *testing.T) {
		w, _ := newRenamingSetup(t, waivePermission)
		ctx, cancel := context.WithCancel(w.ctx)
		w.service.tenantDAO = &swappingTenants{w.service.tenantDAO, func() error {
			cancel()
			return ctx.Err()
		}}
		waive := true

		_, err := w.service.UpdateTenant(ctx, waivedTenant, UpdateTenantRequest{
			Name: "Renamed", Settings: &TenantSettingsInfo{WaiveEndorseEvidence: &waive},
		})

		require.Error(t, err)
		assert.Equal(t, "Waiver", canonicalName(t, w))
		requireNotStoredRecord(t, w, context.Canceled)
	})

	t.Run("when the rename fails", func(t *testing.T) {
		w, names := newRenamingSetup(t, waivePermission)
		before := w.stored(t).Settings
		names.errs["Renamed"] = errStore

		require.ErrorContains(t, w.set(true), errStore.Error())

		assert.Equal(t, "Waiver", canonicalName(t, w))
		assert.Equal(t, "Waiver", w.stored(t).Name)
		assert.Equal(t, before, w.stored(t).Settings)
		requireNotStoredRecord(t, w, errStore)
	})

	t.Run("when the rename fails after it was made", func(t *testing.T) {
		w, names := newRenamingSetup(t, waivePermission)
		names.errs["Renamed"], names.applied["Renamed"] = errStore, true

		require.ErrorContains(t, w.set(true), errStore.Error())

		assert.Equal(t, "Renamed", canonicalName(t, w), "no name is put back")
		assert.Equal(t, "Renamed", w.stored(t).Name)
		assert.False(t, waivesEvidence(w.stored(t).Settings))
		requireNotStoredRecord(t, w, errStore)
	})
}

// The settings a failed rename leaves behind are named in the error, and the
// audit trail keeps saying that the waiver changed.
func TestEvidenceWaiver_FailedUndoIsReported(t *testing.T) {
	errRename, errStore := errors.New("test: rename is down"), errors.New("test: store is down")
	w, names := newRenamingSetup(t, waivePermission)
	names.errs["Renamed"] = errRename
	writes := 0
	w.service.tenantDAO = &swappingTenants{w.service.tenantDAO, func() error {
		if writes++; writes > 1 {
			return errStore
		}
		return nil
	}}

	err := w.set(true)

	require.ErrorContains(t, err, errRename.Error())
	require.ErrorIs(t, err, errStore)
	assert.True(t, waivesEvidence(w.stored(t).Settings))
	assert.Equal(t, []auditRecord{waiverRecord(false, true)}, w.trail.records)
}

// secondAdmin is a tenant service on which a second administrator acts right
// after a rename failed.
type secondAdmin struct {
	*renamingTenants
	act func()
}

func (a *secondAdmin) UpdateTenant(ctx context.Context, id string, patch qrdbsdk.TenantPatch) (*qrdbsdk.ServiceTenantInfo, error) {
	info, err := a.renamingTenants.UpdateTenant(ctx, id, patch)
	if act := a.act; err != nil && act != nil {
		a.act = nil
		act()
	}
	return info, err
}

// What a second administrator changes between the failure of an update and its
// undoing stays, also a rename to the name the failed update asked for.
func TestEvidenceWaiver_UndoKeepsALaterUpdate(t *testing.T) {
	errRename := errors.New("test: rename is down")
	setup := func(t *testing.T, act func(*waiverSetup)) *waiverSetup {
		w, names := newRenamingSetup(t, waivePermission)
		names.errs["Renamed"] = errRename
		w.service.SetTenantService(&secondAdmin{names, func() {
			delete(names.errs, "Renamed")
			act(w)
		}})
		return w
	}
	for _, later := range []string{"Later", "Renamed"} {
		t.Run("rename to "+later, func(t *testing.T) {
			w := setup(t, func(w *waiverSetup) {
				_, err := w.service.tenantSvc.UpdateTenant(w.ctx, waivedTenant, qrdbsdk.TenantPatch{Name: later})
				require.NoError(t, err)
			})

			require.ErrorContains(t, w.set(true), errRename.Error())

			assert.Equal(t, later, canonicalName(t, w))
			assert.Equal(t, later, w.stored(t).Name)
			assert.False(t, waivesEvidence(w.stored(t).Settings))
			requireNotStoredRecord(t, w, errRename)
		})
	}
	t.Run("settings", func(t *testing.T) {
		w := setup(t, func(w *waiverSetup) {
			_, err := w.service.UpdateTenant(w.ctx, waivedTenant, UpdateTenantRequest{
				Name: "Later", Settings: &TenantSettingsInfo{MaxCertificates: 7},
			})
			require.NoError(t, err)
		})

		require.ErrorIs(t, w.set(true), errTenantUpdateSuperseded)

		assert.Equal(t, "Later", canonicalName(t, w))
		assert.Equal(t, 7, w.stored(t).Settings.MaxCertificates)
		assert.True(t, waivesEvidence(w.stored(t).Settings), "the later update kept the setting it read")
		assert.Equal(t, []auditRecord{waiverRecord(false, true)}, w.trail.records)
	})
}

// Another writer changes the setting between the audit record and the write.
// The update is not stored over it, whichever value it asks for.
func TestEvidenceWaiver_UpdateLosesToAConcurrentChange(t *testing.T) {
	for name, want := range map[string]bool{"to the same value": true, "away from an unchanged value": false} {
		t.Run(name, func(t *testing.T) {
			w, _ := newRenamingSetup(t, waivePermission)
			store := w.service.tenantDAO
			w.service.tenantDAO = &swappingTenants{store, func() error {
				tenant := w.stored(t)
				tenant.Settings = &entities.TenantSettings{MaxCertificates: 7, WaiveEndorseEvidence: true}
				return store.Save(w.ctx, tenant)
			}}

			require.ErrorIs(t, w.set(want), errEvidenceWaiverContended)

			assert.Equal(t, "Waiver", canonicalName(t, w))
			assert.Equal(t, &entities.TenantSettings{MaxCertificates: 7, WaiveEndorseEvidence: true}, w.stored(t).Settings)
			if want {
				requireNotStoredRecord(t, w, errEvidenceWaiverContended)
			} else {
				assert.Empty(t, w.trail.records)
			}
		})
	}
}

// A concurrent write of something else is no conflict: the update is applied
// to the record as it then is, and recorded once.
func TestEvidenceWaiver_UpdateIsRetriedOverAnotherWrite(t *testing.T) {
	w, _ := newRenamingSetup(t, waivePermission)
	store, writes := w.service.tenantDAO, 0
	w.service.tenantDAO = &swappingTenants{store, func() error {
		if writes++; writes > 1 {
			return nil
		}
		tenant := w.stored(t)
		tenant.CreatedBy = "other-writer"
		return store.Save(w.ctx, tenant)
	}}

	require.NoError(t, w.set(true))

	assert.Equal(t, "Renamed", canonicalName(t, w))
	assert.Equal(t, "other-writer", w.stored(t).CreatedBy)
	assert.True(t, waivesEvidence(w.stored(t).Settings))
	assert.Equal(t, []auditRecord{waiverRecord(false, true)}, w.trail.records)
}
