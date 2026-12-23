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

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/descope/virtualwebauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// embeddedRefresh is xkmsd on an embedded node with RBAC on, tenant-b's
// enrolled user bea, and the REST handler xkmsd serves.
type embeddedRefresh struct {
	node    *tenantLoginNode
	handler http.Handler
	handle  string
}

// newEmbeddedRefresh enrols bea through her tenant-b invitation and builds
// the REST surface xkmsd serves.
func newEmbeddedRefresh(t *testing.T) *embeddedRefresh {
	t.Helper()
	node := newTenantLoginNode(t)
	ctx := context.Background()
	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	begin, err := node.svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    node.inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	finished, err := node.svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           node.inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts),
	})
	require.NoError(t, err)

	restCfg, err := node.server.buildRESTConfig()
	require.NoError(t, err)
	srv, err := rest.NewServer(restCfg)
	require.NoError(t, err)
	return &embeddedRefresh{
		node:    node,
		handler: srv.Handler(),
		handle:  base64.RawURLEncoding.EncodeToString(webauthn.HandleFromUserID(finished.UserID)),
	}
}

// mint mints a tenant-b session for bea.
func (e *embeddedRefresh) mint(t *testing.T) *token.Pair {
	t.Helper()
	pair, err := e.node.server.tokenIssuer.Mint(context.Background(), &auth.Identity{
		Subject:  e.handle,
		TenantID: "tenant-b",
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle},
	})
	require.NoError(t, err)
	return pair
}

// refresh posts a refresh to xkmsd's handler on a request with no identity,
// as the public route has, naming the system tenant in X-Tenant-Id (not the
// token's), and returns the status.
func (e *embeddedRefresh) refresh(t *testing.T, refreshToken string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"refresh_token": refreshToken})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-Id", qrdbsdk.SystemTenantID)
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	return w.Code
}

// refused pins that a fresh session is refused through the handler and
// through the issuer, with want.
func (e *embeddedRefresh) refused(t *testing.T, want error, msg string) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, e.refresh(t, e.mint(t).RefreshToken), msg)
	_, err := e.node.server.tokenIssuer.Refresh(context.Background(), e.mint(t).RefreshToken)
	require.ErrorIs(t, err, want, msg)
}

// tenantAdmin is a tenant administrator's context, under RBAC.
func tenantAdmin(tenantID string) context.Context {
	return qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(context.Background(), &qrdbsdk.Identity{
		Subject:  tenantID + "-operator",
		TenantID: tenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(tenantID, qrdbsdk.RoleNameAdmin)},
	}), tenantID)
}

// TestEmbeddedRefresh_ActiveUserRefreshes is the control of the embedded
// refresh tests: an enabled user of an active tenant refreshes through
// xkmsd's handler and issuer.
func TestEmbeddedRefresh_ActiveUserRefreshes(t *testing.T) {
	e := newEmbeddedRefresh(t)
	require.Equal(t, http.StatusOK, e.refresh(t, e.mint(t).RefreshToken))
	_, err := e.node.server.tokenIssuer.Refresh(context.Background(), e.mint(t).RefreshToken)
	require.NoError(t, err)
}

// TestEmbeddedRefresh_DisabledUserRefused pins that a user disabled in
// go-qrdb, sessions left in place, cannot refresh: the re-check reads the
// current user record.
func TestEmbeddedRefresh_DisabledUserRefused(t *testing.T) {
	e := newEmbeddedRefresh(t)
	ctx := tenantAdmin("tenant-b")
	users := e.node.server.qrdbClient.Users()
	u, err := users.GetUserByUsername(ctx, "tenant-b", "bea")
	require.NoError(t, err)
	require.NoError(t, users.DisableUser(ctx, u.ID))
	e.refused(t, auth.ErrUserDisabled, "a disabled user must not refresh")
}

// TestEmbeddedRefresh_SuspendedQRDBTenantRefused pins that a tenant
// suspended only in go-qrdb's directory (the XKMS record left active)
// cannot refresh.
func TestEmbeddedRefresh_SuspendedQRDBTenantRefused(t *testing.T) {
	e := newEmbeddedRefresh(t)
	tenants, err := admin.NewTenantAwareAdminService(nil, nil, nil, slog.Default(), "test", nil)
	require.NoError(t, err)
	tenants.SetTenantService(e.node.svc.TenantService())
	e.node.svc.SetTenantRecords(suspendedRecord{})
	require.Equal(t, http.StatusOK, e.refresh(t, e.mint(t).RefreshToken), "no record suspended yet")
	require.NoError(t, tenants.UpdateTenantStatus(tenantAdmin(qrdbsdk.SystemTenantID), "tenant-b", string(qrdbsdk.TenantStatusSuspended)))
	e.refused(t, auth.ErrRefreshSubjectNotFound, "a tenant suspended in go-qrdb must not refresh")
}

// TestEmbeddedRefresh_SuspendedXKMSRecordRefused pins that a tenant whose
// XKMS tenant record alone is suspended (go-qrdb's entry active) cannot
// refresh.
func TestEmbeddedRefresh_SuspendedXKMSRecordRefused(t *testing.T) {
	e := newEmbeddedRefresh(t)
	info, err := e.node.svc.TenantService().GetTenant(tenantAdmin(qrdbsdk.SystemTenantID), "tenant-b")
	require.NoError(t, err)
	require.True(t, info.Status.IsActive(), "go-qrdb's entry stays active")
	e.node.svc.SetTenantRecords(suspendedRecord{tenantID: "tenant-b"})
	e.refused(t, auth.ErrRefreshSubjectNotFound, "a tenant with a suspended XKMS record must not refresh")
}

// suspendedRecord answers tenantID's XKMS tenant record as suspended and
// keeps no record for any other tenant (absent reads as active).
type suspendedRecord struct {
	xkms.TenantRecords
	tenantID string
}

func (r suspendedRecord) TenantRecord(_ context.Context, tenantID string) (*transport.TenantRecord, error) {
	if r.tenantID == "" || tenantID != r.tenantID {
		return nil, nil
	}
	return &transport.TenantRecord{Status: transport.TenantStatusSuspended}, nil
}
