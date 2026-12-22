package admin

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// TestTenantAwareAdminService_SetTenantDAO_StoresSettingsBesidePlainFactory
// proves xkmsd's wiring: over a plain (non-tenant-aware) storage factory, the
// tenant store passed to SetTenantDAO is where the endorse-01 evidence
// setting the admin API writes lands, so the ACME handler reading the same
// store enforces it.
func TestTenantAwareAdminService_SetTenantDAO_StoresSettingsBesidePlainFactory(t *testing.T) {
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	plain, err := acmeobjstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)
	records, err := acmeobjstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)
	tenants, err := records.TenantDAO()
	require.NoError(t, err)

	svc := mustTenantAwareAdminService(t, nil, plain, newTestQRDB(t), slog.Default(), "1.0.0")
	svc.SetTenantService(newFakeTenantServicer())
	svc.SetTenantDAO(tenants)

	ctx := context.Background()
	required := true
	_, err = svc.CreateTenant(ctx, CreateTenantRequest{
		AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(),
		ID:       "tenant-wired",
		Name:     "Wired",
		Settings: &TenantSettingsInfo{RequireEndorseEvidence: &required},
	})
	require.NoError(t, err)

	stored, err := tenants.Get(ctx, entities.StringToEntityID("tenant-wired"))
	require.NoError(t, err)
	require.NotNil(t, stored.Settings)
	require.True(t, stored.Settings.RequireEndorseEvidence)

	svc.SetTenantDAO(nil)
	require.NotNil(t, svc.tenantDAO, "a nil store must not unset the wired one")
}
