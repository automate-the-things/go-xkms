// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// The admin service xkmsd composes changes a tenant's evidence waiver while
// the ACME server records it, and not with acme.audit switched off.
func TestFinalizeAdminModule_EvidenceWaiverNeedsAnEnabledTrail(t *testing.T) {
	original, originalGRPC := adminRouterState.Load(), adminGRPCState.Load()
	t.Cleanup(func() {
		adminRouterState.Store(original)
		adminGRPCState.Store(originalGRPC)
	})
	srv, err := server.New(newServeTestConfig(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, srv.Shutdown()) })
	ctx := auth.WithIdentity(context.Background(), userIdentity(firstBootAdmin(t, srv.QRDBClient())))

	for name, enabled := range map[string]bool{"audit on": true, "audit off": false} {
		t.Run(name, func(t *testing.T) {
			trail, err := audit.NewFileAuditLogger(&audit.Config{
				Enabled: enabled, LogPath: filepath.Join(t.TempDir(), "audit.log"),
			})
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, trail.Close()) })
			kv, err := kvadapter.New(xkmsstorage.NewMemory())
			require.NoError(t, err)
			records, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
			require.NoError(t, err)
			tenants, err := records.TenantDAO()
			require.NoError(t, err)
			require.NoError(t, tenants.Save(ctx, &entities.Tenant{ID: qrdbsdk.SystemTenantID, Status: entities.TenantStatusActive}))
			var log bytes.Buffer
			require.NoError(t, finalizeAdminModule(srv, &acmeServer{auditLog: trail, tenants: tenants},
				slog.New(slog.NewTextHandler(&log, nil))))

			waive := true
			_, err = (*adminGRPCState.Load()).UpdateTenant(ctx, &adminv1.UpdateTenantRequest{
				TenantId: qrdbsdk.SystemTenantID, Settings: &adminv1.TenantSettings{WaiveEndorseEvidence: &waive},
			})

			stored, getErr := tenants.Get(ctx, entities.StringToEntityID(qrdbsdk.SystemTenantID))
			require.NoError(t, getErr)
			if enabled {
				require.NoError(t, err)
				require.NotNil(t, stored.Settings)
				assert.True(t, stored.Settings.WaiveEndorseEvidence)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error()+log.String(), "without an enabled audit trail")
			assert.Nil(t, stored.Settings)
		})
	}
}
