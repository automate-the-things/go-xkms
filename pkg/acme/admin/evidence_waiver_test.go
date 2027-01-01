//go:build codec_json

// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

const (
	waivedTenant    = "tenant-waiver"
	waivePermission = "acme_endorsements:waive_evidence"
)

// denyingRBAC refuses as go-qrdb does what grants does not list.
type denyingRBAC struct{ grantRBAC }

func (d *denyingRBAC) Authorize(ctx context.Context, id *qrdbtransport.Identity, resource, action string) error {
	if d.grantRBAC.Authorize(ctx, id, resource, action) != nil {
		return &qrdbsdk.PermissionDeniedError{}
	}
	return nil
}

// waiverSetup is a tenant service holding waivedTenant with no waiver, called
// by a system-tenant administrator who holds grants.
type waiverSetup struct {
	service *TenantAwareAdminService
	trail   *recordingAudit
	gate    *PermissionGate
	ctx     context.Context
}

func newWaiverSetup(t *testing.T, grants ...string) *waiverSetup {
	t.Helper()
	held := map[string]bool{}
	for _, g := range grants {
		held[g] = true
	}
	w := &waiverSetup{
		service: newTenantAwareTestService(t),
		trail:   &recordingAudit{},
		gate:    NewPermissionGate(auth.NewAuthorizer(&denyingRBAC{grantRBAC{grants: held}}), discardLogger()),
		ctx:     auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin-1", TenantID: qrdbsdk.SystemTenantID}),
	}
	w.service.SetEvidenceWaiverControl(w.gate, w.trail)
	_, err := w.service.CreateTenant(w.ctx, CreateTenantRequest{
		AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: waivedTenant, Name: "Waiver",
	})
	require.NoError(t, err)
	return w
}

func (w *waiverSetup) set(waive bool) error {
	_, err := w.service.UpdateTenant(w.ctx, waivedTenant, UpdateTenantRequest{
		Name: "Renamed", Settings: &TenantSettingsInfo{WaiveEndorseEvidence: &waive},
	})
	return err
}

func (w *waiverSetup) stored(t *testing.T) *entities.Tenant {
	t.Helper()
	tenant, err := w.service.tenantDAO.Get(w.ctx, entities.StringToEntityID(waivedTenant))
	require.NoError(t, err)
	return tenant
}

func waiverRecord(old, now bool) auditRecord {
	return auditRecord{
		event: audit.EventEvidenceWaiverChanged, actor: "admin:admin-1", resource: "tenant:" + waivedTenant,
		action: "waive_evidence", result: audit.ResultSuccess,
		details: map[string]interface{}{
			"tenant": waivedTenant, "setting": "waive_endorse_evidence", "old_value": old, "new_value": now,
		},
	}
}

func TestEvidenceWaiver_EachChangeIsAuditedWithBothValues(t *testing.T) {
	w := newWaiverSetup(t, waivePermission)

	require.NoError(t, w.set(true))
	assert.True(t, w.stored(t).Settings.WaiveEndorseEvidence)
	require.NoError(t, w.set(true), "the same value again is no change")
	require.NoError(t, w.set(false))
	assert.False(t, w.stored(t).Settings.WaiveEndorseEvidence)

	assert.Equal(t, []auditRecord{waiverRecord(false, true), waiverRecord(true, false)}, w.trail.records)
}

// unflushedTrail is an audit trail that takes every event and fails to bring
// it to disk.
type unflushedTrail struct {
	*recordingAudit
	err error
}

func (l *unflushedTrail) Flush() error { return l.err }

// TestEvidenceWaiver_AppliesOnlyWhenOnDisk proves that a change the trail has
// queued but could not write is refused, and is recorded as not stored.
func TestEvidenceWaiver_AppliesOnlyWhenOnDisk(t *testing.T) {
	t.Run("a flush that fails", func(t *testing.T) {
		errDisk := errors.New("test: the disk is full")
		w := newWaiverSetup(t, waivePermission)
		w.service.SetEvidenceWaiverControl(w.gate, &unflushedTrail{recordingAudit: w.trail, err: errDisk})

		err := w.set(true)

		require.ErrorIs(t, err, errDisk)
		var unwritten *audit.ErrAuditWriteFailed
		require.ErrorAs(t, err, &unwritten)
		assert.Equal(t, "Waiver", w.stored(t).Name)
		assert.False(t, waivesEvidence(w.stored(t).Settings))
		require.Len(t, w.trail.records, 2)
		assert.Equal(t, waiverRecord(false, true), w.trail.records[0])
		assert.Equal(t, audit.ResultFailure, w.trail.records[1].result)
	})

	t.Run("a log file that cannot be written", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "audit")
		cfg := &audit.Config{
			Enabled: true, LogPath: filepath.Join(dir, "audit.log"),
			MaxSizeMB: 1, MaxAgeDays: 1, MaxBackups: 1, BufferSize: 16, FlushIntervalSeconds: 60,
		}
		trail, err := audit.NewFileAuditLogger(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, trail.Close()) })
		w := newWaiverSetup(t, waivePermission)
		w.service.SetEvidenceWaiverControl(w.gate, trail)
		// The trail opens its file on the first write; a file in place of
		// its directory makes that write fail after the event was queued.
		require.NoError(t, os.RemoveAll(dir))
		require.NoError(t, os.WriteFile(dir, nil, 0o600))

		require.Error(t, w.set(true))
		assert.False(t, waivesEvidence(w.stored(t).Settings))

		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, w.set(true), "the trail works again")
		assert.True(t, waivesEvidence(w.stored(t).Settings))
		written, err := os.ReadFile(cfg.LogPath)
		require.NoError(t, err)
		assert.Contains(t, string(written), string(audit.EventEvidenceWaiverChanged), "on disk when the update returns")
	})
}

func TestEvidenceWaiver_RefusedChangeAppliesNothing(t *testing.T) {
	errTrail := errors.New("test: audit trail is down")
	var denied *qrdbsdk.PermissionDeniedError
	tests := map[string]struct {
		grants []string
		breaks func(*waiverSetup)
		check  func(*testing.T, error)
	}{
		"without the permission": {
			grants: []string{"tenants:update", "tenants:create", "acme_endorsements:approve"},
			check:  func(t *testing.T, err error) { assert.ErrorAs(t, err, &denied) },
		},
		"on a service that was never wired": {
			grants: []string{waivePermission},
			breaks: func(w *waiverSetup) { w.service.waiverControl.Store(nil) },
			check:  func(t *testing.T, err error) { assert.ErrorIs(t, err, ErrGateNotConfigured) },
		},
		"with no audit trail": {
			grants: []string{waivePermission},
			breaks: func(w *waiverSetup) { w.service.SetEvidenceWaiverControl(w.gate, nil) },
			check:  func(t *testing.T, err error) { assert.ErrorIs(t, err, errEvidenceWaiverUnaudited) },
		},
		"with audit logging off": {
			grants: []string{waivePermission},
			breaks: func(w *waiverSetup) { w.service.SetEvidenceWaiverControl(w.gate, audit.NewNoOpLogger()) },
			check:  func(t *testing.T, err error) { assert.ErrorIs(t, err, errEvidenceWaiverUnaudited) },
		},
		"with a nil pointer for a trail": {
			grants: []string{waivePermission},
			breaks: func(w *waiverSetup) {
				w.service.SetEvidenceWaiverControl(w.gate, (*audit.FileAuditLogger)(nil))
			},
			check: func(t *testing.T, err error) { assert.ErrorIs(t, err, errEvidenceWaiverUnaudited) },
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			w := newWaiverSetup(t, tt.grants...)
			if tt.breaks != nil {
				tt.breaks(w)
			}

			tt.check(t, w.set(true))

			assert.Equal(t, "Waiver", w.stored(t).Name, "the rename in the same request is not applied")
			assert.False(t, waivesEvidence(w.stored(t).Settings))
			assert.Empty(t, w.trail.records)
		})
	}

	t.Run("when the change cannot be audited", func(t *testing.T) {
		w := newWaiverSetup(t, waivePermission)
		w.trail.errs = map[audit.Result]error{audit.ResultSuccess: errTrail}

		require.ErrorIs(t, w.set(true), errTrail)

		assert.False(t, waivesEvidence(w.stored(t).Settings))
	})
}

// failingTenantSaves is a tenant record store that saves nothing.
type failingTenantSaves struct {
	qrdbsdk.GenericDAO[*entities.Tenant]
	err error
}

func (f *failingTenantSaves) Save(context.Context, *entities.Tenant) error { return f.err }

func (f *failingTenantSaves) SaveIfAbsent(context.Context, *entities.Tenant) (bool, error) {
	return false, f.err
}

func (f *failingTenantSaves) CompareAndSwap(context.Context, *entities.Tenant, *entities.Tenant) (bool, error) {
	return false, f.err
}

// A tenant created with the waiver needs the permission as a change does,
// whichever route creates it, and is not created without it.
func TestEvidenceWaiver_CreateNeedsThePermission(t *testing.T) {
	waive := true
	settings := &TenantSettingsInfo{WaiveEndorseEvidence: &waive}
	create := CreateTenantRequest{
		AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(),
		ID: "tenant-new", Name: "New", Settings: settings,
	}
	var denied *qrdbsdk.PermissionDeniedError

	t.Run("refused", func(t *testing.T) {
		w := newWaiverSetup(t)
		_, err := w.service.CreateTenant(w.ctx, create)
		require.ErrorAs(t, err, &denied)
		_, err = w.service.GetTenant(w.ctx, create.ID)
		assert.ErrorIs(t, err, ErrTenantNotFound)

		require.ErrorAs(t, w.service.CreateTenantRecord(w.ctx, create.ID, create.Name, settings), &denied)
		record, err := w.service.TenantRecord(w.ctx, create.ID)
		require.NoError(t, err)
		assert.Nil(t, record)
		assert.Empty(t, w.trail.records)
	})

	t.Run("permitted", func(t *testing.T) {
		w := newWaiverSetup(t, waivePermission)
		created, err := w.service.CreateTenant(w.ctx, create)
		require.NoError(t, err)
		require.NotNil(t, created.Settings.WaiveEndorseEvidence)
		assert.True(t, *created.Settings.WaiveEndorseEvidence)
		require.NoError(t, w.service.CreateTenantRecord(w.ctx, "tenant-core", "Core", settings))
		require.Len(t, w.trail.records, 2)
		assert.Equal(t, "tenant:tenant-new", w.trail.records[0].resource)
		assert.Equal(t, "tenant:tenant-core", w.trail.records[1].resource)
	})

	t.Run("created without its settings, and completed by an update", func(t *testing.T) {
		w := newWaiverSetup(t, waivePermission)
		errStore := errors.New("test: store is down")
		store := w.service.tenantDAO
		w.service.tenantDAO = &failingTenantSaves{GenericDAO: store, err: errStore}

		created, err := w.service.CreateTenant(w.ctx, create)

		assert.Nil(t, created)
		require.ErrorContains(t, err, "tenant tenant-new was created without its settings")
		require.ErrorContains(t, err, "an update of its settings completes it")
		require.ErrorContains(t, err, errStore.Error())
		require.Len(t, w.trail.records, 2)
		assert.Equal(t, audit.ResultFailure, w.trail.records[1].result)

		w.service.tenantDAO = store
		_, err = w.service.UpdateTenant(w.ctx, create.ID, UpdateTenantRequest{Settings: settings})
		require.NoError(t, err)
		got, err := w.service.GetTenant(w.ctx, create.ID)
		require.NoError(t, err)
		assert.Equal(t, create.Name, got.Name)
		require.NotNil(t, got.Settings)
		assert.True(t, *got.Settings.WaiveEndorseEvidence)
		require.Len(t, w.trail.records, 3)
		assert.Equal(t, audit.ResultSuccess, w.trail.records[2].result)
	})

	t.Run("without the waiver a failed settings write is not returned", func(t *testing.T) {
		w := newWaiverSetup(t)
		w.service.tenantDAO = &failingTenantSaves{GenericDAO: w.service.tenantDAO, err: errors.New("test: store is down")}
		plain := create
		plain.Settings = &TenantSettingsInfo{MaxCertificates: 3}

		created, err := w.service.CreateTenant(w.ctx, plain)

		require.NoError(t, err)
		assert.Equal(t, create.ID, created.ID)
	})

	t.Run("with no tenant store no waiver is reported", func(t *testing.T) {
		w := newWaiverSetup(t, waivePermission)
		w.service.tenantDAO = nil

		_, err := w.service.CreateTenant(w.ctx, create)
		require.ErrorIs(t, err, errEvidenceWaiverNoStore)
		_, err = w.service.GetTenant(w.ctx, create.ID)
		require.ErrorIs(t, err, ErrTenantNotFound)
		require.ErrorIs(t, w.service.CreateTenantRecord(w.ctx, "tenant-core", "Core", settings), errEvidenceWaiverNoStore)
		require.ErrorIs(t, w.set(true), errEvidenceWaiverNoStore)
		assert.Equal(t, "Waiver", canonicalName(t, w))
		assert.Empty(t, w.trail.records)
	})

	t.Run("a record that is then not stored is audited as failed", func(t *testing.T) {
		w := newWaiverSetup(t, waivePermission)
		errStore := errors.New("test: store is down")
		w.service.tenantDAO = &failingTenantSaves{GenericDAO: w.service.tenantDAO, err: errStore}

		require.ErrorIs(t, w.service.CreateTenantRecord(w.ctx, "tenant-core", "Core", settings), errStore)

		require.Len(t, w.trail.records, 2)
		assert.Equal(t, audit.ResultFailure, w.trail.records[1].result)
		assert.Equal(t, errStore.Error(), w.trail.records[1].details["reason"])
	})
}

// The refusal reaches a REST caller as the 403 a missing route permission is.
func TestEvidenceWaiver_RESTRefusalIsForbidden(t *testing.T) {
	w := newWaiverSetup(t, "tenants:update", string(qrdbsdk.PermissionTenantsUpdateCross))
	router := mux.NewRouter()
	NewTenantHandlers(w.service, discardLogger()).RegisterRoutes(router, nil, w.gate)
	send := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/tenants"+path, strings.NewReader(body))
		req = addUserToRequest(req, &AuthenticatedUser{UserID: "admin-1", TenantID: qrdbsdk.SystemTenantID})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	other := send(http.MethodPut, "/"+waivedTenant, `{"name":"Waiver","settings":{"max_certificates":3}}`)
	require.Equal(t, http.StatusOK, other.Code, other.Body.String())
	refused := send(http.MethodPut, "/"+waivedTenant, `{"name":"Waiver","settings":{"waive_endorse_evidence":true}}`)
	assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	assert.False(t, waivesEvidence(w.stored(t).Settings))
}
