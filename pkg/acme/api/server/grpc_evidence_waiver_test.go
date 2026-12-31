// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// storedSettingsService answers with the settings the last write asked for.
// Every other TenantService method is unset.
type storedSettingsService struct {
	admin.TenantService
	settings *admin.TenantSettingsInfo
}

func (s *storedSettingsService) CreateTenant(_ context.Context, req admin.CreateTenantRequest) (*admin.TenantInfo, error) {
	s.settings = req.Settings
	return &admin.TenantInfo{ID: req.ID, Settings: s.settings}, nil
}

func (s *storedSettingsService) UpdateTenant(_ context.Context, id string, req admin.UpdateTenantRequest) (*admin.TenantInfo, error) {
	s.settings = req.Settings
	return &admin.TenantInfo{ID: id, Settings: s.settings}, nil
}

func (s *storedSettingsService) GetTenant(_ context.Context, id string) (*admin.TenantInfo, error) {
	return &admin.TenantInfo{ID: id, Settings: s.settings}, nil
}

// The gRPC settings carry the evidence waiver both ways, and one the caller
// leaves out reaches the service as left out, not as false.
func TestAdminServiceTenantSettings_CarryTheEvidenceWaiver(t *testing.T) {
	no, yes := false, true
	for name, waive := range map[string]*bool{"omitted": nil, "false": &no, "true": &yes} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			service := &storedSettingsService{}
			srv := NewAdminServiceServer(nil, service, slog.New(slog.DiscardHandler))
			settings := &adminv1.TenantSettings{WaiveEndorseEvidence: waive}

			created, err := srv.CreateTenant(ctx, &adminv1.CreateTenantRequest{Id: "acme", Settings: settings})
			require.NoError(t, err)
			assert.Equal(t, waive, service.settings.WaiveEndorseEvidence)
			assert.Equal(t, waive, created.GetSettings().WaiveEndorseEvidence)

			service.settings = nil
			updated, err := srv.UpdateTenant(ctx, &adminv1.UpdateTenantRequest{TenantId: "acme", Settings: settings})
			require.NoError(t, err)
			assert.Equal(t, waive, service.settings.WaiveEndorseEvidence)
			assert.Equal(t, waive, updated.GetSettings().WaiveEndorseEvidence)

			read, err := srv.GetTenant(ctx, &adminv1.GetTenantRequest{TenantId: "acme"})
			require.NoError(t, err)
			assert.Equal(t, waive, read.GetSettings().WaiveEndorseEvidence)
		})
	}
}

// tenantUpdater is an RBAC client whose callers may update a tenant and
// nothing else.
type tenantUpdater struct{}

func (tenantUpdater) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if resource != "tenants" || action != "update" {
		return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action}
	}
	return nil
}

func (tenantUpdater) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (tenantUpdater) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// oneTenant is a tenant service that holds every tenant it is asked for. Its
// other methods are the nil interface's, and panic.
type oneTenant struct{ qrdbsdk.ServiceTenantServicer }

func (oneTenant) GetTenant(_ context.Context, id string) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: id, Name: "Acme", Status: qrdbsdk.TenantStatusActive}, nil
}

func (oneTenant) UpdateTenant(_ context.Context, id string, patch qrdbsdk.TenantPatch) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: id, Name: patch.Name, Status: qrdbsdk.TenantStatusActive}, nil
}

// A caller who may update the tenant and may not waive the evidence is told so,
// not that the server failed.
func TestAdminServiceUpdateTenant_DeniedWaiverIsPermissionDenied(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	records, err := objstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := records.TenantDAO()
	require.NoError(t, err)
	service, err := admin.NewTenantAwareAdminService(nil, nil, nil, logger, "test", nil)
	require.NoError(t, err)
	service.SetTenantService(oneTenant{})
	service.SetTenantDAO(tenants)
	service.SetEvidenceWaiverControl(admin.NewPermissionGate(auth.NewAuthorizer(tenantUpdater{}), logger), nil)
	srv := NewAdminServiceServer(nil, service, logger)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "tenant-admin", TenantID: "acme"})
	update := func(settings *adminv1.TenantSettings) error {
		_, err := srv.UpdateTenant(ctx, &adminv1.UpdateTenantRequest{TenantId: "acme", Name: "Acme", Settings: settings})
		return err
	}
	waive := true

	require.NoError(t, update(&adminv1.TenantSettings{}))
	assert.Equal(t, codes.PermissionDenied, status.Code(update(&adminv1.TenantSettings{WaiveEndorseEvidence: &waive})))
}
