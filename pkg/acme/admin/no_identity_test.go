//go:build codec_json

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

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestTenantAwareAdmin_NoIdentityRefused is #2664: a context with no
// identity is refused with auth.ErrUnauthenticated by every tenant
// operation, never taken for the platform.
func TestTenantAwareAdmin_NoIdentityRefused(t *testing.T) {
	f := newBindingFixture(t)
	ctx := context.Background()

	_, err := f.svc.CreateTenant(ctx, CreateTenantRequest{ID: "tenant-c", Name: "C"})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "CreateTenant")
	_, err = f.svc.GetTenant(platformCtx(), "tenant-c")
	require.ErrorIs(t, err, ErrTenantNotFound, "the refused tenant must not exist")

	require.ErrorIs(t, f.svc.UpdateTenantStatus(ctx, boundTenantB, entities.TenantStatusSuspended),
		auth.ErrUnauthenticated, "UpdateTenantStatus")

	_, _, err = f.svc.ListTenants(ctx, ListTenantsRequest{})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListTenants")

	_, err = f.svc.GetTenant(ctx, boundTenantB)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "GetTenant")

	require.ErrorIs(t, admitTenant(ctx, "op", boundTenantB), auth.ErrUnauthenticated, "admitTenant")
}

// TestTenantAwareAdmin_ListRefusalsNameTheOperation proves the tenant
// intermediate CA and EAB listings refuse a context with no identity and name
// their operation in the refusal.
func TestTenantAwareAdmin_ListRefusalsNameTheOperation(t *testing.T) {
	f := newBindingFixture(t)
	ctx := context.Background()

	_, err := f.svc.ListTenantIntermediateCAs(ctx, boundTenantB)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListTenantIntermediateCAs")
	assert.Contains(t, err.Error(), "list tenant intermediate CAs")

	_, _, err = f.svc.ListTenantEABs(ctx, boundTenantB, ListEABRequest{})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListTenantEABs")
	assert.Contains(t, err.Error(), "list tenant EABs")
}

// TestAdminService_NoIdentityRefused proves the ACME account, order and
// certificate views refuse a context with no identity instead of listing
// every tenant's records.
// TestInspectionCA_NoIdentityRefused proves a tenant's inspection authority is
// made, read and destroyed by no context without an identity: a refused
// creation makes no key, and a refused destruction leaves the authority.
func TestInspectionCA_NoIdentityRefused(t *testing.T) {
	f := newInspectionFixture(t)
	svc := f.replica(t)
	ctx, own := context.Background(), callerCtx(inspectedTenant)

	_, err := svc.CreateInspectionCA(ctx, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "CreateInspectionCA")
	assert.Zero(t, f.keyCount(t), "a refused creation must make no key")
	_, err = svc.GetInspectionCA(own, inspectedTenant)
	require.ErrorIs(t, err, ErrInspectionCANotFound, "a refused creation must leave no reservation")

	made, err := svc.CreateInspectionCA(own, inspectedTenant, CreateInspectionCARequest{CommonName: "x"})
	require.NoError(t, err)
	info, err := svc.GetInspectionCA(ctx, inspectedTenant)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "GetInspectionCA")
	assert.Nil(t, info)
	require.ErrorIs(t, svc.DestroyInspectionCA(ctx, inspectedTenant), auth.ErrUnauthenticated, "DestroyInspectionCA")

	kept, err := svc.GetInspectionCA(own, inspectedTenant)
	require.NoError(t, err)
	assert.Equal(t, made, kept, "a refused destruction must leave the authority")
	assert.Equal(t, 1, f.keyCount(t), "a refused destruction must leave the key")
}

func TestAdminService_NoIdentityRefused(t *testing.T) {
	f := newACMEScopeFixture(t)
	ctx := context.Background()

	_, _, err := f.svc.ListAccounts(ctx, ListAccountsRequest{})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListAccounts")
	_, err = f.svc.GetAccount(ctx, accountB)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "GetAccount")
	require.ErrorIs(t, f.svc.DisableAccount(ctx, accountB), auth.ErrUnauthenticated, "DisableAccount")
	assert.Equal(t, "valid", f.accountStatus(t, accountB))

	_, _, err = f.svc.ListOrders(ctx, ListOrdersRequest{})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListOrders")
	_, err = f.svc.GetOrder(ctx, orderB, accountB)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "GetOrder")

	_, _, err = f.svc.ListCertificates(ctx, ListCertificatesRequest{})
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "ListCertificates")
	_, err = f.svc.GetStats(ctx)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "GetStats")

	_, confined, err := callerTenant(ctx)
	require.ErrorIs(t, err, auth.ErrUnauthenticated, "callerTenant")
	assert.False(t, confined)
}

// TestListAuditLogs_NoIdentityUnauthenticated proves the audit trail answers
// a request with no identity 401, never as a platform caller.
func TestListAuditLogs_NoIdentityUnauthenticated(t *testing.T) {
	h := &Handlers{}
	w := httptest.NewRecorder()
	h.ListAuditLogs(w, httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs", nil))
	assert.Equal(t, http.StatusUnauthorized, w.Code)
}

// TestListCertificates_NoIdentityUnauthenticated proves the certificate list
// handler, over a real admin service holding certificates, answers a request
// with no identity 401 and lists nothing.
func TestListCertificates_NoIdentityUnauthenticated(t *testing.T) {
	f := newACMEScopeFixture(t)
	h := NewHandlers(f.svc, discardLogger())

	w := httptest.NewRecorder()
	h.ListCertificates(w, httptest.NewRequest(http.MethodGet, "/admin/certificates", nil))
	assert.Equal(t, http.StatusUnauthorized, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "a.example.com")
	assert.NotContains(t, w.Body.String(), "b.example.com")

	w = httptest.NewRecorder()
	h.ListCertificates(w, httptest.NewRequest(http.MethodGet, "/admin/certificates", nil).WithContext(platformCtx()))
	assert.Equal(t, http.StatusOK, w.Code, "the platform caller must still list certificates: %s", w.Body.String())
}
