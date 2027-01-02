// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// A served CA changes a tenant's evidence waiver while it keeps an audit
// trail, and not with audit logging switched off.
func TestServe_EvidenceWaiverNeedsAnEnabledTrail(t *testing.T) {
	for name, enabled := range map[string]bool{"audit on": true, "audit off": false} {
		t.Run(name, func(t *testing.T) {
			kv, err := kvadapter.New(xkmsstorage.NewMemory())
			require.NoError(t, err)
			factory, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
			require.NoError(t, err)
			cfg := validConfig()
			cfg.ACME.HTTPSAddr = fmt.Sprintf("127.0.0.1:%d", getAvailablePort(t))
			cfg.Audit.Enabled = enabled
			cfg.Audit.LogPath = filepath.Join(t.TempDir(), "audit.log")
			tca, err := New(WithCA(newMockCA()), WithStorageFactory(factory), WithQRDB(newTestQRDB(t)),
				WithMultiTenant(), WithConfig(cfg))
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- tca.Serve(ctx) }()
			defer func() {
				cancel()
				assert.NoError(t, <-done)
			}()
			waitForListener(t, cfg.ACME.HTTPSAddr)

			tenants, ok := tca.AdminService().(*admin.TenantAwareAdminService)
			require.True(t, ok)
			waive := true
			caller := auth.WithIdentity(ctx, &auth.Identity{Subject: "admin-1", TenantID: qrdbsdk.SystemTenantID})
			err = tenants.CreateTenantRecord(caller, "tenant-a", "A", &admin.TenantSettingsInfo{WaiveEndorseEvidence: &waive})

			record, readErr := tenants.TenantRecord(caller, "tenant-a")
			require.NoError(t, readErr)
			if enabled {
				require.NoError(t, err)
				require.NotNil(t, record)
				assert.True(t, *record.Settings.WaiveEndorseEvidence)
				return
			}
			require.ErrorContains(t, err, "without an enabled audit trail")
			assert.Nil(t, record)
		})
	}
}
