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

package xkms

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/continuous"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

const permVerdictsList = auth.ResourceAttestationVerdicts + ":" + auth.ActionList

// verdictService returns a service whose callers hold exactly perms, over a
// store with n verdicts of acme's dev-1, one second apart from start.
func verdictService(t *testing.T, n int, start time.Time, perms ...string) *XKMSService {
	t.Helper()
	store, err := continuous.NewStore(continuous.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	for i := range n {
		require.NoError(t, store.SaveVerdict(context.Background(), continuous.Verdict{
			Tenant: "acme", DeviceID: "dev-1", Cause: "pcr mismatch", At: start.Add(time.Duration(i) * time.Second),
		}))
	}
	grants := map[string]bool{}
	for _, p := range perms {
		grants[p] = true
	}
	svc := &XKMSService{}
	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: grants}))
	svc.SetAttestationVerdictStore(store)
	require.Same(t, store, svc.AttestationVerdictStore())
	return svc
}

// A device with more verdicts than a page holds is read whole, newest first,
// although a verdict arrives between every two pages.
func TestListAttestationVerdicts_PagesNewestFirst(t *testing.T) {
	const saved = 5
	start := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	svc := verdictService(t, saved, start, permVerdictsList)
	ctx := tenantCtx("acme")

	var got []time.Time
	req := &continuous.ListVerdictsRequest{DeviceID: "dev-1", Limit: 2}
	for page := range saved {
		resp, err := svc.ListAttestationVerdicts(ctx, req)
		require.NoError(t, err)
		for _, v := range resp.Verdicts {
			assert.Equal(t, "acme", v.Tenant)
			assert.Equal(t, "pcr mismatch", v.Cause)
			got = append(got, v.At.UTC())
		}
		if resp.NextCursor == "" {
			break
		}
		req.Cursor = resp.NextCursor
		require.NoError(t, svc.AttestationVerdictStore().SaveVerdict(ctx, continuous.Verdict{
			Tenant: "acme", DeviceID: "dev-1", Verified: true, At: start.Add(time.Hour + time.Duration(page)*time.Second),
		}))
	}
	want := make([]time.Time, 0, saved)
	for i := saved - 1; i >= 0; i-- {
		want = append(want, start.Add(time.Duration(i)*time.Second))
	}
	assert.Equal(t, want, got)
}

// A caller of another tenant holding the permission gets, for acme's device,
// the answer it gets for a device that exists nowhere. So does a caller with
// no tenant, who is the system tenant's.
func TestListAttestationVerdicts_OtherTenantReadsNothing(t *testing.T) {
	svc := verdictService(t, 3, time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC), permVerdictsList)
	own, err := svc.ListAttestationVerdicts(tenantCtx("acme"), &continuous.ListVerdictsRequest{DeviceID: "dev-1"})
	require.NoError(t, err)
	require.Len(t, own.Verdicts, 3)

	noTenant := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "operator"})
	for name, ctx := range map[string]context.Context{"globex": tenantCtx("globex"), "no tenant": noTenant} {
		t.Run(name, func(t *testing.T) {
			theirs, err := svc.ListAttestationVerdicts(ctx, &continuous.ListVerdictsRequest{DeviceID: "dev-1"})
			require.NoError(t, err)
			assert.Empty(t, theirs.Verdicts)
			unknown, err := svc.ListAttestationVerdicts(ctx, &continuous.ListVerdictsRequest{DeviceID: "no-such-device"})
			require.NoError(t, err)
			assert.Equal(t, unknown, theirs)
		})
	}
}

// Without attestation_verdicts:list the caller is refused with the typed
// error, whatever else it holds and whatever it asks for.
func TestListAttestationVerdicts_RequiresPermission(t *testing.T) {
	svc := verdictService(t, 1, time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC),
		auth.ResourceAttestationVerifier+":"+auth.ActionVerify, auth.ResourceAttestationEndorsements+":"+auth.ActionList)
	for name, req := range map[string]*continuous.ListVerdictsRequest{
		"own device": {DeviceID: "dev-1"}, "unknown device": {DeviceID: "no-such-device"}, "no request": nil,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := svc.ListAttestationVerdicts(tenantCtx("acme"), req)
			requireDenied(t, err)
			assert.Nil(t, resp)
		})
	}
	_, err := svc.ListAttestationVerdicts(context.Background(), &continuous.ListVerdictsRequest{DeviceID: "dev-1"})
	require.Error(t, err, "a caller with no identity is refused")
}

func TestListAttestationVerdicts_RequestErrors(t *testing.T) {
	svc := verdictService(t, 1, time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC), permVerdictsList)
	_, err := svc.ListAttestationVerdicts(tenantCtx("acme"), nil)
	assert.ErrorIs(t, err, continuous.ErrNilRequest)
	_, err = svc.ListAttestationVerdicts(tenantCtx("acme"), &continuous.ListVerdictsRequest{DeviceID: "dev-1", Cursor: "x"})
	var input *continuous.InputError
	require.ErrorAs(t, err, &input)
	assert.Equal(t, "cursor", input.Field)
}

func TestListAttestationVerdicts_NotConfigured(t *testing.T) {
	svc := &XKMSService{}
	assert.Nil(t, svc.AttestationVerdictStore())
	_, err := svc.ListAttestationVerdicts(tenantCtx("acme"), &continuous.ListVerdictsRequest{DeviceID: "dev-1"})
	assert.ErrorIs(t, err, ErrNotConfigured)
}
