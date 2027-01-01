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

func countAll[T qrdbsdk.Entity](t *testing.T, d qrdbsdk.GenericDAO[T]) int {
	t.Helper()
	n := 0
	require.NoError(t, d.ForEachPage(context.Background(), qrdbsdk.PageQuery{PageSize: 100}, func(p qrdbsdk.PageResult[T]) error {
		n += len(p.Entities)
		return nil
	}))
	return n
}

// TestCreateTenant_RemovesACMEDataLeftUnderItsID: ACME accounts and orders
// a failed cleanup left under a tenant ID do not pass to a tenant created
// again under that ID.
func TestCreateTenant_RemovesACMEDataLeftUnderItsID(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const reused = "tenant-leftover"

	svc, _ := f.lifetime(t)
	shared, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, shared.Save(ctx, &entities.ACMEAccount{ID: 201, TenantID: reused, Key: "k1"}))
	orders, err := f.factory.OrderDAO(201)
	require.NoError(t, err)
	require.NoError(t, orders.Save(ctx, &entities.ACMEOrder{ID: 301, AccountID: 201, Status: "ready"}))
	scoped, err := f.factory.ForTenant(reused)
	require.NoError(t, err)
	scopedAccounts, err := scoped.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, scopedAccounts.Save(ctx, &entities.ACMEAccount{ID: 202, TenantID: reused, Key: "k2"}))

	_, err = svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: reused, Name: "again"})
	require.NoError(t, err)

	assert.Zero(t, countAll(t, shared), "an account left under the tenant ID passed to the new tenant")
	assert.Zero(t, countAll(t, scopedAccounts), "an own-store account left under the tenant ID passed to the new tenant")
	assert.Zero(t, countAll(t, orders), "an order left under the tenant ID passed to the new tenant")
}

// TestPrepareTenantCreation_RemovesACMEDataLeftUnderItsID: the core tenant
// route, which prepares the ID and then saves the tenant's record through
// CreateTenantRecord, leaves no account or order a failed cleanup left under
// the ID to the new tenant.
func TestPrepareTenantCreation_RemovesACMEDataLeftUnderItsID(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const reused = "tenant-leftover-core"

	svc, _ := f.lifetime(t)
	shared, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, shared.Save(ctx, &entities.ACMEAccount{ID: 211, TenantID: reused, Key: "k1"}))
	orders, err := f.factory.OrderDAO(211)
	require.NoError(t, err)
	require.NoError(t, orders.Save(ctx, &entities.ACMEOrder{ID: 311, AccountID: 211, Status: "ready"}))
	scoped, err := f.factory.ForTenant(reused)
	require.NoError(t, err)
	scopedAccounts, err := scoped.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, scopedAccounts.Save(ctx, &entities.ACMEAccount{ID: 212, TenantID: reused, Key: "k2"}))

	svc.SetTenantService(newFakeTenantServicer())
	require.NoError(t, svc.PrepareTenantCreation(ctx, reused))
	require.NoError(t, svc.CreateTenantRecord(ctx, reused, "again", nil))

	assert.Zero(t, countAll(t, shared), "an account left under the tenant ID passed to the new tenant")
	assert.Zero(t, countAll(t, scopedAccounts), "an own-store account left under the tenant ID passed to the new tenant")
	assert.Zero(t, countAll(t, orders), "an order left under the tenant ID passed to the new tenant")
}

// TestDeleteTenant_RemovesAccountOrders: deleting a tenant removes the
// orders of its accounts with them.
func TestDeleteTenant_RemovesAccountOrders(t *testing.T) {
	ctx := context.Background()
	f := newTenantCARestartFixture(t)
	const gone = "tenant-orders"

	svc, _ := f.lifetime(t)
	_, err := svc.CreateTenant(ctx, CreateTenantRequest{AdminUsername: testAdminUsername, AdminKeyFingerprint: testAdminKeyFingerprint(), ID: gone, Name: gone})
	require.NoError(t, err)
	shared, err := f.factory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, shared.Save(ctx, &entities.ACMEAccount{ID: 401, TenantID: gone, Key: "k1"}))
	orders, err := f.factory.OrderDAO(401)
	require.NoError(t, err)
	require.NoError(t, orders.Save(ctx, &entities.ACMEOrder{ID: 501, AccountID: 401, Status: "ready"}))

	require.NoError(t, svc.DeleteTenant(ctx, gone))
	assert.Zero(t, countAll(t, orders), "a deleted tenant's ready order outlived it")
}
