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

package main

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// nonExportableProvider is a software provider that reports every key as
// non-exportable, as a PKCS#11 token does: an inspection authority's key is
// made in no other backend.
type nonExportableProvider struct{ types.KeyProvider }

func (nonExportableProvider) KeyCustody(context.Context, *types.KeyAttributes) (types.KeyCustodyReport, error) {
	return types.KeyCustodyReport{StorageClass: types.StorageSoftware, Exportability: types.KeyNonExportable}, nil
}

// TestInspectionCA_TenantAdminCreatesItsOwn proves a tenant administrator
// makes its own tenant's inspection authority while the key service's issuer
// policy is the one the admin service asks, as xkmsd wires it.
func TestInspectionCA_TenantAdminCreatesItsOwn(t *testing.T) {
	const tenant = "tenant-inspected"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	l := startSVIDLifetime(t, svidE2EConfig(t), logger)
	adminSvc := svidAdmin(t, l, logger)

	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: nonExportableProvider{provider}, CertStorage: storage.New()})
	require.NoError(t, err)
	adminSvc.SetTenantCAKeys(backendkms.NewForBackend(base))

	_, err = adminSvc.CreateTenant(svidSystemAdminCtx(), admin.CreateTenantRequest{
		ID: tenant, Name: "Inspected tenant",
		AdminUsername: "tenant-admin", AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
	})
	require.NoError(t, err)

	tenantAdmin := oracleContext(tenant)
	made, err := adminSvc.CreateInspectionCA(tenantAdmin, tenant, admin.CreateInspectionCARequest{CommonName: "Outbound Inspection"})
	require.NoError(t, err)
	assert.Equal(t, entities.CAStatusActive, made.Status)

	kept, err := adminSvc.GetInspectionCA(tenantAdmin, tenant)
	require.NoError(t, err, "the creation was not rolled back")
	assert.Equal(t, made.ID, kept.ID)
}
