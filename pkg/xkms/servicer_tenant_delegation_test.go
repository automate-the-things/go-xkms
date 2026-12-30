// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package xkms

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// fakeTenantServicer is a partial ServiceTenantServicer. Embedding the
// interface satisfies the (large) method set; only the methods the xkms tenant
// servicer delegates to are overridden, each capturing its call for assertions.
type fakeTenantServicer struct {
	qrdbsdk.ServiceTenantServicer

	createID, createName string
	createIsolation      qrdbsdk.TenantIsolationType
	createOptCount       int
	createReturn         *qrdbsdk.ServiceTenantInfo

	getReturn  *qrdbsdk.ServiceTenantInfo
	getErr     error
	listReturn []qrdbsdk.ServiceTenantInfo

	deletedID string

	checkedTenantID     string
	checkedMode         qrdbsdk.StrategyID
	checkBarrierModeErr error
}

// CheckBarrierMode overrides the embedded interface's nil method (which would
// panic if invoked) with a deterministic allow-by-default result, recording the
// call for assertions. xkms does not currently delegate to it, but the override
// future-proofs the fake against the go-qrdb TenantServicer interface addition.
func (f *fakeTenantServicer) CheckBarrierMode(_ context.Context, tenantID string, mode qrdbsdk.StrategyID) error {
	f.checkedTenantID, f.checkedMode = tenantID, mode
	return f.checkBarrierModeErr
}

func (f *fakeTenantServicer) CreateTenant(_ context.Context, id, name string, iso qrdbsdk.TenantIsolationType, opts ...qrdbsdk.CreateTenantOption) (*qrdbsdk.ServiceTenantInfo, error) {
	f.createID, f.createName, f.createIsolation, f.createOptCount = id, name, iso, len(opts)
	if f.createReturn != nil {
		return f.createReturn, nil
	}
	return &qrdbsdk.ServiceTenantInfo{ID: id, Name: name, IsolationType: iso}, nil
}

func (f *fakeTenantServicer) GetTenant(_ context.Context, _ string) (*qrdbsdk.ServiceTenantInfo, error) {
	return f.getReturn, f.getErr
}

func (f *fakeTenantServicer) ListTenants(_ context.Context) ([]qrdbsdk.ServiceTenantInfo, error) {
	return f.listReturn, nil
}

func (f *fakeTenantServicer) DeleteTenant(_ context.Context, id string) error {
	f.deletedID = id
	return nil
}

func (f *fakeTenantServicer) UpdateEntitlements(_ context.Context, tenantID string, ents *qrdbsdk.Entitlements) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: tenantID, Name: tenantID, Entitlements: ents}, nil
}

func (f *fakeTenantServicer) UpdateQuotas(_ context.Context, tenantID string, q *qrdbsdk.Quotas) (*qrdbsdk.ServiceTenantInfo, error) {
	return &qrdbsdk.ServiceTenantInfo{ID: tenantID, Name: tenantID, Quotas: q}, nil
}

func TestCreateTenant_DelegatesToTenantService(t *testing.T) {
	fake := &fakeTenantServicer{}
	svc := &XKMSService{}
	svc.SetTenantService(fake)

	resp, err := svc.CreateTenant(context.Background(), &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(),
		ID:                "acme",
		Name:              "Acme Corp",
		IsolationType:     transport.TenantIsolationType(qrdbsdk.TenantIsolationBarrier),
		BarrierAutoUnseal: true,
	})
	require.NoError(t, err)
	assert.Equal(t, "acme", fake.createID)
	assert.Equal(t, "Acme Corp", fake.createName)
	assert.Equal(t, qrdbsdk.TenantIsolationBarrier, fake.createIsolation)
	assert.Equal(t, 2, fake.createOptCount, "WithBarrierAutoUnseal and WithFirstAdmin options must be forwarded")
	assert.Equal(t, "acme", resp.Tenant.ID)
	assert.Equal(t, transport.TenantIsolationType(qrdbsdk.TenantIsolationBarrier), resp.Tenant.IsolationType)
}

func TestGetTenant_DelegatesAndMapsQuotasEntitlements(t *testing.T) {
	fake := &fakeTenantServicer{
		getReturn: &qrdbsdk.ServiceTenantInfo{
			ID:            "acme",
			Name:          "Acme",
			IsolationType: qrdbsdk.TenantIsolationVolume,
			Quotas:        &qrdbsdk.Quotas{MaxDatabases: 5, MaxKeys: 100},
			Entitlements:  &qrdbsdk.Entitlements{AllowVolumeStorage: true, AllowedIsolationModes: []string{"volume"}},
		},
	}
	svc := &XKMSService{}
	svc.SetTenantService(fake)

	resp, err := svc.GetTenant(context.Background(), "acme")
	require.NoError(t, err)
	require.NotNil(t, resp.Tenant.Quotas)
	assert.Equal(t, int64(5), resp.Tenant.Quotas.MaxDatabases)
	require.NotNil(t, resp.Tenant.Entitlements)
	assert.True(t, resp.Tenant.Entitlements.AllowVolumeStorage)
	assert.Equal(t, transport.TenantIsolationType(qrdbsdk.TenantIsolationVolume), resp.Tenant.IsolationType)
}

func TestListTenants_DelegatesAndMaps(t *testing.T) {
	fake := &fakeTenantServicer{
		listReturn: []qrdbsdk.ServiceTenantInfo{
			{ID: "a", Name: "A"},
			{ID: "b", Name: "B"},
		},
	}
	svc := &XKMSService{}
	svc.SetTenantService(fake)

	resp, err := svc.ListTenants(context.Background())
	require.NoError(t, err)
	require.Len(t, resp.Tenants, 2)
	assert.Equal(t, "a", resp.Tenants[0].ID)
	assert.Equal(t, "b", resp.Tenants[1].ID)
}

// TestGetTenant_CarriesGoQRDBStatus proves the tenant lifecycle surfaces
// go-qrdb's operational tenant status on the wire TenantInfo.
func TestGetTenant_CarriesGoQRDBStatus(t *testing.T) {
	fake := &fakeTenantServicer{
		getReturn: &qrdbsdk.ServiceTenantInfo{ID: "t1", Name: "T1", Status: qrdbsdk.TenantStatusSuspended},
	}
	svc := &XKMSService{}
	svc.SetTenantService(fake)

	resp, err := svc.GetTenant(context.Background(), "t1")
	require.NoError(t, err)
	assert.Equal(t, "suspended", string(resp.Tenant.Status))
}

// TestListTenantDetails_FiltersOnGoQRDBStatus proves the tenant list filters
// on go-qrdb's status. A tenant with no status (a record written before
// go-qrdb carried the field) matches no filter: go-qrdb fails it closed.
func TestListTenantDetails_FiltersOnGoQRDBStatus(t *testing.T) {
	fake := &fakeTenantServicer{
		listReturn: []qrdbsdk.ServiceTenantInfo{
			{ID: "a", Name: "A", Status: qrdbsdk.TenantStatusActive},
			{ID: "b", Name: "B", Status: qrdbsdk.TenantStatusSuspended},
			{ID: "c", Name: "C", Status: qrdbsdk.TenantStatusDisabled},
			{ID: "d", Name: "D"},
		},
	}
	svc := &XKMSService{}
	svc.SetTenantService(fake)
	want := map[string]string{"a": "active", "b": "suspended", "c": "disabled", "d": ""}

	for _, tc := range []struct {
		status string
		ids    []string
	}{
		{"", []string{"a", "b", "c", "d"}},
		{"active", []string{"a"}},
		{"suspended", []string{"b"}},
		{"disabled", []string{"c"}},
	} {
		t.Run("status="+tc.status, func(t *testing.T) {
			details, err := svc.ListTenantDetails(context.Background(), tc.status)
			require.NoError(t, err)
			ids := make([]string, 0, len(details))
			for i := range details {
				ids = append(ids, details[i].Tenant.ID)
				assert.Equal(t, want[details[i].Tenant.ID], string(details[i].Tenant.Status))
			}
			assert.Equal(t, tc.ids, ids)
		})
	}
}

func TestDeleteTenant_Delegates(t *testing.T) {
	fake := &fakeTenantServicer{}
	svc := &XKMSService{}
	svc.SetTenantService(fake)

	require.NoError(t, svc.DeleteTenant(context.Background(), "acme"))
	assert.Equal(t, "acme", fake.deletedID)
}

// failingDeleteTenants is a tenant service whose deletion does not commit.
type failingDeleteTenants struct {
	*fakeTenantServicer
	err error
}

func (f failingDeleteTenants) DeleteTenant(context.Context, string) error { return f.err }

// releaseRecords records whether the inventory was read and released.
type releaseRecords struct {
	TenantRecords
	prepared, released bool
}

func (r *releaseRecords) PrepareTenantRelease(context.Context, string) func(context.Context) {
	r.prepared = true
	return func(context.Context) { r.released = true }
}

func (r *releaseRecords) DeleteTenantRecord(context.Context, string) error { return nil }

// The tenant's CA data is released only once go-qrdb commits the deletion:
// a delete that fails keeps a live tenant's CA keys.
func TestDeleteTenant_ReleasesOnlyAfterCommit(t *testing.T) {
	failure := errors.New("delete did not commit")
	records := &releaseRecords{}
	svc := &XKMSService{}
	svc.SetTenantRecords(records)
	svc.SetTenantService(failingDeleteTenants{fakeTenantServicer: &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}, err: failure})

	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), failure)
	assert.True(t, records.prepared, "the inventory must be read before the deletion")
	assert.False(t, records.released, "a failed delete released the tenant's CA data")

	records = &releaseRecords{}
	svc.SetTenantRecords(records)
	fake := &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}
	svc.SetTenantService(fake)
	require.NoError(t, svc.DeleteTenant(context.Background(), "acme"))
	assert.Equal(t, "acme", fake.deletedID)
	assert.True(t, records.released, "a committed delete must release the tenant's CA data")
}

// endedRecords are records that cannot be prepared or read when told so, and
// that count the ends of deletions.
type endedRecords struct {
	releaseRecords
	unprepared bool
	readErr    error
	ended      int
}

func (r *endedRecords) PrepareTenantRelease(ctx context.Context, id string) func(context.Context) {
	if r.unprepared {
		return nil
	}
	return r.releaseRecords.PrepareTenantRelease(ctx, id)
}

func (r *endedRecords) TenantRecord(context.Context, string) (*transport.TenantRecord, error) {
	return nil, r.readErr
}

func (r *endedRecords) DeleteTenantRecord(context.Context, string) error {
	r.ended++
	return nil
}

// While the tenant records are awaited, a deletion would leave the tenant's CA
// keys: it is refused and can be repeated.
func TestDeleteTenant_RecordsAwaited(t *testing.T) {
	fake := &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}
	svc := &XKMSService{}
	svc.SetTenantService(fake)
	svc.AwaitTenantRecords()
	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), ErrTenantRecordsPending)
	assert.Empty(t, fake.deletedID)

	records := &releaseRecords{}
	svc.SetTenantRecords(records)
	require.NoError(t, svc.DeleteTenant(context.Background(), "acme"))
	assert.Equal(t, "acme", fake.deletedID)
	assert.True(t, records.released)
}

// A record that cannot be read is reported as such, never as a tenant that
// does not exist.
func TestDeleteTenant_RecordReadFailureIsNotMissing(t *testing.T) {
	unreadable := errors.New("record store down")
	svc := &XKMSService{}
	svc.SetTenantRecords(&endedRecords{readErr: unreadable})
	svc.SetTenantService(&fakeTenantServicer{getErr: qrdbsdk.ErrTenantMissing})

	err := svc.DeleteTenant(context.Background(), "acme")
	require.ErrorIs(t, err, unreadable)
	var recordErr *TenantRecordError
	require.ErrorAs(t, err, &recordErr)
	assert.NotErrorIs(t, err, qrdbsdk.ErrTenantMissing)
	assert.False(t, qrdbsdk.IsNotFound(err))
}

// Records that cannot be prepared stop the deletion before it begins, and a
// deletion that fails is ended in the records.
func TestDeleteTenant_RecordsPreparedAndEnded(t *testing.T) {
	fake := &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}
	records := &endedRecords{unprepared: true}
	svc := &XKMSService{}
	svc.SetTenantRecords(records)
	svc.SetTenantService(fake)
	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), errTenantNotPrepared)
	assert.Empty(t, fake.deletedID)

	failure := errors.New("delete did not commit")
	records.unprepared = false
	svc.SetTenantService(failingDeleteTenants{fakeTenantServicer: fake, err: failure})
	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), failure)
	assert.Equal(t, 1, records.ended)
	assert.False(t, records.released)
}

func TestUpdateTenantEntitlements_Delegates(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&fakeTenantServicer{})

	resp, err := svc.UpdateTenantEntitlements(context.Background(), &transport.UpdateTenantEntitlementsRequest{
		TenantID: "acme",
		Entitlements: transport.TenantEntitlements{
			AllowedIsolationModes: []string{"prefix", "volume"},
			AllowVolumeStorage:    true,
		},
	})
	require.NoError(t, err)
	require.NotNil(t, resp.Tenant.Entitlements)
	assert.True(t, resp.Tenant.Entitlements.AllowVolumeStorage)
	assert.Equal(t, []string{"prefix", "volume"}, resp.Tenant.Entitlements.AllowedIsolationModes)
}

func TestUpdateTenantQuotas_Delegates(t *testing.T) {
	svc := &XKMSService{}
	svc.SetTenantService(&fakeTenantServicer{})

	resp, err := svc.UpdateTenantQuotas(context.Background(), &transport.UpdateTenantQuotasRequest{
		TenantID: "acme",
		Quotas:   transport.TenantQuotas{MaxDatabases: 7, MaxKeys: 500},
	})
	require.NoError(t, err)
	require.NotNil(t, resp.Tenant.Quotas)
	assert.Equal(t, int64(7), resp.Tenant.Quotas.MaxDatabases)
	assert.Equal(t, int64(500), resp.Tenant.Quotas.MaxKeys)
}

func TestUpdateTenantEntitlements_RequiresTenantService(t *testing.T) {
	svc := &XKMSService{}
	_, err := svc.UpdateTenantEntitlements(context.Background(), &transport.UpdateTenantEntitlementsRequest{TenantID: "acme"})
	assert.ErrorIs(t, err, ErrTenantServiceNotConfigured)
}
