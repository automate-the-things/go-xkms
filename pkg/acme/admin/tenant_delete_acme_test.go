// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package admin

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// A tenant ID is reusable: a tenant made again under a deleted tenant's ID
// inherits none of its ACME accounts or external account binding records.
// Another tenant's accounts and bindings stay.
func TestDeleteTenant_RecreatedTenantInheritsNoAccounts(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const gone, other = "tenant-reused", "tenant-other"

	svc, _ := f.lifetime(t)
	tenants := newFakeTenantServicer()
	svc.SetTenantService(tenants)
	for _, id := range []string{gone, other} {
		_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: id, Name: id})
		require.NoError(t, err)
		_, err = svc.CreateTenantEAB(ctx, id, CreateEABRequest{})
		require.NoError(t, err)
	}

	shared, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, shared.Save(ctx, &entities.ACMEAccount{ID: 101, TenantID: gone, Key: "k1"}))
	require.NoError(t, shared.Save(ctx, &entities.ACMEAccount{ID: 102, TenantID: other, Key: "k2"}))
	scoped, err := f.factory.ForTenant(gone)
	require.NoError(t, err)
	scopedAccounts, err := scoped.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, scopedAccounts.Save(ctx, &entities.ACMEAccount{ID: 103, TenantID: gone, Key: "k3"}))

	require.NoError(t, svc.DeleteTenant(ctx, gone))
	_, err = svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: gone, Name: "again"})
	require.NoError(t, err)

	tenantOf := func(d qrdbsdk.GenericDAO[*entities.ACMEAccount]) []uint64 {
		var ids []uint64
		require.NoError(t, d.ForEachPage(ctx, qrdbsdk.PageQuery{PageSize: 100}, func(p qrdbsdk.PageResult[*entities.ACMEAccount]) error {
			for _, a := range p.Entities {
				ids = append(ids, a.ID)
			}
			return nil
		}))
		return ids
	}
	assert.ElementsMatch(t, []uint64{102}, tenantOf(shared), "the deleted tenant's account outlived it")
	assert.Empty(t, tenantOf(scopedAccounts), "the deleted tenant's own-store account outlived it")

	eabs, _, err := svc.ListTenantEABs(ctx, gone, ListEABRequest{})
	require.NoError(t, err)
	assert.Empty(t, eabs, "the recreated tenant inherited the deleted tenant's bindings")
	eabs, _, err = svc.ListTenantEABs(ctx, other, ListEABRequest{})
	require.NoError(t, err)
	assert.Len(t, eabs, 1, "another tenant's binding must stay")
}
