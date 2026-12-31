// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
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
