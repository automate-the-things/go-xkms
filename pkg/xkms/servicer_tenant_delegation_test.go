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
	"fmt"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"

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

// Records that cannot be prepared stop the deletion before it begins. One that
// fails leaves the record of the living tenant alone: only records that can
// take a deletion back are told of it.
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
	assert.Zero(t, records.ended, "the record of a tenant that lives on was deleted")
	assert.False(t, records.released)

	// Records with an abort of their own are told by it alone.
	lifecycle := &lifecycleRecords{}
	svc.SetTenantRecords(lifecycle)
	require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), failure)
	assert.Equal(t, []string{"begin", "abort"}, lifecycle.calls)
}

// lifecycleRecords are records that take part in creations and deletions, and
// that name in calls what they were asked, in order.
type lifecycleRecords struct {
	TenantRecords
	calls      []string
	prepareErr error
	beginErr   error
	releaseErr error
	record     *transport.TenantRecord
	// onBegin runs once a deletion is prepared.
	onBegin func()
}

var _ TenantLifecycleRecords = (*lifecycleRecords)(nil)

func (r *lifecycleRecords) called(what string) { r.calls = append(r.calls, what) }

func (r *lifecycleRecords) PrepareTenantCreation(context.Context, string) error {
	r.called("prepare creation")
	return r.prepareErr
}

func (r *lifecycleRecords) CreateTenantRecord(context.Context, string, string, *transport.TenantSettingsInfo) error {
	r.called("create record")
	return nil
}

func (r *lifecycleRecords) PrepareTenantRelease(context.Context, string) func(context.Context) {
	r.called("prepare release")
	return func(context.Context) {}
}

func (r *lifecycleRecords) BeginTenantDeletion(context.Context, string) (release func(context.Context) error, abort func(context.Context), err error) {
	r.called("begin")
	if r.beginErr != nil {
		return nil, nil, r.beginErr
	}
	if r.onBegin != nil {
		r.onBegin()
	}
	return func(ctx context.Context) error {
			if ctx.Err() == nil {
				r.called("release")
			}
			return r.releaseErr
		}, func(context.Context) {
			r.called("abort")
		}, nil
}

func (r *lifecycleRecords) ReleaseDeletedTenant(context.Context, string) error {
	r.called("release deleted")
	return nil
}

func (r *lifecycleRecords) TenantRecord(context.Context, string) (*transport.TenantRecord, error) {
	return r.record, nil
}

func (r *lifecycleRecords) DeleteTenantRecord(context.Context, string) error {
	r.called("delete record")
	return nil
}

// orderedTenants are tenants that report to records when go-qrdb is asked, and
// that answer a deletion with what onDelete returns.
type orderedTenants struct {
	*fakeTenantServicer
	records  *lifecycleRecords
	onDelete func() error
}

func (o orderedTenants) CreateTenant(ctx context.Context, id, name string, iso qrdbsdk.TenantIsolationType, opts ...qrdbsdk.CreateTenantOption) (*qrdbsdk.ServiceTenantInfo, error) {
	o.records.called("create")
	return o.fakeTenantServicer.CreateTenant(ctx, id, name, iso, opts...)
}

func (o orderedTenants) DeleteTenant(context.Context, string) error {
	o.records.called("delete")
	return o.onDelete()
}

// What an earlier tenant left is removed before go-qrdb is asked for the new
// one. While that is not possible, or the records are not there yet, go-qrdb is
// not asked.
func TestCreateTenant_RecordsPreparedBeforeCreation(t *testing.T) {
	req := &transport.CreateTenantRequest{ID: "acme", Name: "Acme", AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM()}
	records := &lifecycleRecords{}
	tenants := orderedTenants{fakeTenantServicer: &fakeTenantServicer{createReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme", Name: "Acme"}}, records: records}
	svc := &XKMSService{}
	svc.SetTenantService(tenants)
	svc.AwaitTenantRecords()
	_, err := svc.CreateTenant(context.Background(), req)
	require.ErrorIs(t, err, ErrTenantRecordsPending)
	_, err = svc.CreateTenantWithAdmin(context.Background(), req, TenantFirstAdmin{Username: "first", KeyFingerprint: fmt.Sprintf("%064x", 1)}, nil)
	require.ErrorIs(t, err, ErrTenantRecordsPending)
	assert.Empty(t, records.calls)

	svc.SetTenantRecords(records)
	records.prepareErr = errors.New("a key is left")
	_, err = svc.CreateTenant(context.Background(), req)
	require.ErrorIs(t, err, records.prepareErr)
	var recordErr *TenantRecordError
	require.ErrorAs(t, err, &recordErr)
	assert.Equal(t, []string{"prepare creation"}, records.calls)

	records.calls, records.prepareErr = nil, nil
	_, err = svc.CreateTenant(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, []string{"prepare creation", "create", "create record"}, records.calls)
}

// A deletion that answers an error is judged by what go-qrdb holds afterwards.
// A tenant that is gone is released, one known to live on gets its deletion
// taken back, and on doubt neither happens.
func TestDeleteTenant_Outcomes(t *testing.T) {
	failure := errors.New("delete answered an error")
	created := time.Now()
	alive := &qrdbsdk.ServiceTenantInfo{ID: "acme", CreatedAt: created}
	again := &qrdbsdk.ServiceTenantInfo{ID: "acme", CreatedAt: created.Add(time.Second)}
	released, aborted, unknown := []string{"release", "delete record"}, []string{"abort"}, []string(nil)
	for name, tc := range map[string]struct {
		err    error
		after  *qrdbsdk.ServiceTenantInfo
		getErr error
		cancel bool
		want   []string
	}{
		"committed":                      {getErr: qrdbsdk.ErrTenantMissing, want: released},
		"committed, caller gone":         {getErr: qrdbsdk.ErrTenantMissing, cancel: true, want: released},
		"gone":                           {err: failure, getErr: qrdbsdk.ErrTenantMissing, want: released},
		"gone, caller too":               {err: failure, getErr: qrdbsdk.ErrTenantMissing, cancel: true, want: released},
		"gone and made again":            {err: failure, after: again, want: released},
		"still there":                    {err: failure, after: alive, want: aborted},
		"still there, timed out":         {err: fmt.Errorf("delete: %w", context.DeadlineExceeded), after: alive, want: unknown},
		"still there, cancelled":         {err: fmt.Errorf("delete: %w", context.Canceled), after: alive, want: unknown},
		"still there, caller gone":       {err: failure, after: alive, cancel: true, want: unknown},
		"still there, torn down in part": {err: &qrdbsdk.TenantTeardownError{TenantID: "acme", Err: failure}, after: alive, want: unknown},
		"unreadable":                     {err: failure, getErr: errors.New("tenant service down"), want: unknown},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			records := &lifecycleRecords{}
			fake := &fakeTenantServicer{getReturn: alive}
			svc := &XKMSService{}
			svc.SetTenantRecords(records)
			svc.SetTenantService(orderedTenants{fakeTenantServicer: fake, records: records, onDelete: func() error {
				fake.getReturn, fake.getErr = tc.after, tc.getErr
				if tc.cancel {
					cancel()
				}
				return tc.err
			}})
			err := svc.DeleteTenant(ctx, "acme")
			if tc.err == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.err)
			}
			assert.Equal(t, append([]string{"begin", "delete"}, tc.want...), records.calls)
		})
	}
}

// answeringTenants answers each read of the tenant with the next of its answers.
type answeringTenants struct {
	orderedTenants
	answers []*qrdbsdk.ServiceTenantInfo
}

func (a *answeringTenants) GetTenant(context.Context, string) (*qrdbsdk.ServiceTenantInfo, error) {
	next := a.answers[0]
	a.answers = a.answers[1:]
	if next == nil {
		return nil, qrdbsdk.ErrTenantMissing
	}
	return next, nil
}

// go-qrdb deletes by ID alone, so it is asked only while it holds the tenant
// whose records were prepared.
func TestDeleteTenant_ChangedWhilePrepared(t *testing.T) {
	alive := &qrdbsdk.ServiceTenantInfo{ID: "acme", CreatedAt: time.Now()}
	again := &qrdbsdk.ServiceTenantInfo{ID: "acme", CreatedAt: alive.CreatedAt.Add(time.Second)}
	unprepared := errors.New("record store down")
	for name, tc := range map[string]struct {
		after    *qrdbsdk.ServiceTenantInfo
		record   *transport.TenantRecord
		beginErr error
		want     error
		calls    []string
	}{
		"replaced":                {after: again, want: errTenantReplaced, calls: []string{"begin", "abort"}},
		"gone":                    {want: qrdbsdk.ErrTenantMissing, calls: []string{"begin"}},
		"gone, record left":       {record: &transport.TenantRecord{}, calls: []string{"begin", "release deleted", "delete record"}},
		"gone, nothing prepared":  {beginErr: unprepared, want: qrdbsdk.ErrTenantMissing, calls: []string{"begin"}},
		"there, nothing prepared": {after: alive, beginErr: unprepared, want: unprepared, calls: []string{"begin"}},
	} {
		t.Run(name, func(t *testing.T) {
			records := &lifecycleRecords{record: tc.record, beginErr: tc.beginErr}
			svc := &XKMSService{}
			svc.SetTenantRecords(records)
			svc.SetTenantService(&answeringTenants{
				orderedTenants: orderedTenants{fakeTenantServicer: &fakeTenantServicer{}, records: records, onDelete: func() error { return nil }},
				answers:        []*qrdbsdk.ServiceTenantInfo{alive, tc.after},
			})
			require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), tc.want)
			assert.Equal(t, tc.calls, records.calls)
		})
	}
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

// lockedTenants are orderedTenants that offer the lifecycle lock of one
// replica.
type lockedTenants struct {
	orderedTenants
	locks   *leaselock.Locker
	lockErr error
}

func (l lockedTenants) LockTenantLifecycle(ctx context.Context, tenantID string) (TenantLifecycleLock, error) {
	if l.lockErr != nil {
		return nil, l.lockErr
	}
	return l.locks.Lock(ctx, tenantID)
}

// unrecordedTenants are tenants without records whose lock, once taken, is hit
// by onLock.
type unrecordedTenants struct {
	*fakeTenantServicer
	locks  *leaselock.Locker
	onLock func()
}

func (u unrecordedTenants) LockTenantLifecycle(ctx context.Context, tenantID string) (TenantLifecycleLock, error) {
	lock, err := u.locks.Lock(ctx, tenantID)
	u.onLock()
	return lock, err
}

func createAcme(svc *XKMSService) error {
	_, err := svc.CreateTenantWithAdmin(context.Background(), &transport.CreateTenantRequest{ID: "acme", Name: "Acme"},
		TenantFirstAdmin{Username: "first", KeyFingerprint: fmt.Sprintf("%064x", 1)}, nil)
	return err
}

// A tenant is not made under an ID on one replica while another replica
// deletes the tenant that has it, up to the end of its release.
func TestTenantLifecycle_OneAtATimeAcrossReplicas(t *testing.T) {
	leases, records := leaselocktest.New(), &lifecycleRecords{}
	fake := &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}, createReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}
	replica := func(onDelete func() error) *XKMSService {
		svc := &XKMSService{}
		svc.SetTenantRecords(records)
		svc.SetTenantService(lockedTenants{
			orderedTenants: orderedTenants{fakeTenantServicer: fake, records: records, onDelete: onDelete},
			locks:          leaselock.New(leases, "tenants/", time.Minute),
		})
		return svc
	}
	creator, created := replica(nil), make(chan error, 1)
	deleter := replica(func() error {
		go func() { created <- createAcme(creator) }()
		select {
		case err := <-created:
			t.Errorf("the creation did not wait for the deletion: %v", err)
			created <- err
		case <-time.After(200 * time.Millisecond):
		}
		return nil
	})
	require.NoError(t, deleter.DeleteTenant(context.Background(), "acme"))
	require.NoError(t, <-created)
	assert.Equal(t, []string{"begin", "delete", "release", "delete record", "prepare creation", "create", "create record"}, records.calls)
	assert.False(t, leases.Held("tenants/acme"))
}

// Without the lifecycle lock nothing is made, deleted or released. A record
// whose tenant's release was not carried out stays.
func TestTenantLifecycle_LockNotHeld(t *testing.T) {
	down := errors.New("lease service down")
	setup := func(lockErr error) (*XKMSService, *lifecycleRecords, *leaselocktest.Leases, *func() error) {
		leases, records, onDelete := leaselocktest.New(), &lifecycleRecords{}, func() error { return nil }
		svc := &XKMSService{}
		svc.SetTenantRecords(records)
		svc.SetTenantService(lockedTenants{
			orderedTenants: orderedTenants{
				fakeTenantServicer: &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}},
				records:            records,
				onDelete:           func() error { return onDelete() },
			},
			locks:   leaselock.New(leases, "tenants/", time.Minute),
			lockErr: lockErr,
		})
		return svc, records, leases, &onDelete
	}
	t.Run("refused", func(t *testing.T) {
		svc, records, _, _ := setup(down)
		require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), down)
		require.ErrorIs(t, createAcme(svc), down)
		assert.Empty(t, records.calls)
	})
	t.Run("lost before the deletion", func(t *testing.T) {
		svc, records, leases, _ := setup(nil)
		records.onBegin = func() { leases.FailRenewals(down) }
		require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), down)
		assert.Equal(t, []string{"begin", "abort"}, records.calls)
	})
	t.Run("lost before a deletion without records", func(t *testing.T) {
		leases := leaselocktest.New()
		fake := &fakeTenantServicer{getReturn: &qrdbsdk.ServiceTenantInfo{ID: "acme"}}
		svc := &XKMSService{}
		svc.SetTenantService(unrecordedTenants{fake, leaselock.New(leases, "tenants/", time.Minute), func() { leases.FailRenewals(down) }})
		require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), down)
		assert.Empty(t, fake.deletedID)
	})
	t.Run("lost before the release", func(t *testing.T) {
		svc, records, leases, onDelete := setup(nil)
		*onDelete = func() error { leases.FailRenewals(down); return nil }
		err := svc.DeleteTenant(context.Background(), "acme")
		require.ErrorIs(t, err, down)
		var recordErr *TenantRecordError
		require.ErrorAs(t, err, &recordErr)
		assert.Equal(t, []string{"begin", "delete"}, records.calls)
	})
	t.Run("release failed", func(t *testing.T) {
		svc, records, _, _ := setup(nil)
		records.releaseErr = errors.New("tenant cannot be read")
		require.ErrorIs(t, svc.DeleteTenant(context.Background(), "acme"), records.releaseErr)
		assert.Equal(t, []string{"begin", "delete", "release"}, records.calls)
	})
}

// A creation prepared while a tenant has the ID is refused as a conflict and
// does not reach go-qrdb. One that comes with settings waits for the records
// at startup like any other.
func TestCreateTenant_ConflictAndPendingSettings(t *testing.T) {
	records := &lifecycleRecords{prepareErr: fmt.Errorf("prepare: %w", qrdbsdk.ErrTenantExists)}
	svc := &XKMSService{}
	svc.SetTenantService(orderedTenants{fakeTenantServicer: &fakeTenantServicer{}, records: records})
	svc.AwaitTenantRecords()
	_, err := svc.CreateTenantWithAdmin(context.Background(), &transport.CreateTenantRequest{ID: "acme", Name: "Acme"},
		TenantFirstAdmin{Username: "first", KeyFingerprint: fmt.Sprintf("%064x", 1)}, &transport.TenantSettingsInfo{})
	require.ErrorIs(t, err, ErrTenantRecordsPending)

	svc.SetTenantRecords(records)
	err = createAcme(svc)
	require.ErrorIs(t, err, qrdbsdk.ErrTenantExists)
	var recordErr *TenantRecordError
	assert.False(t, errors.As(err, &recordErr), "a conflict is not a failure of the record store")
	assert.Equal(t, []string{"prepare creation"}, records.calls)
}
