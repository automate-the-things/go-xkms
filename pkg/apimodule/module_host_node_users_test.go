// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package apimodule

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// nodeHostedModule composes the module's own REST host (no WithRESTServer)
// over an embedded go-qrdb node that enforces authentication, the way a
// host that embeds a node wires it, and mounts its routes on a router.
func nodeHostedModule(t *testing.T, opts ...Option) (*Module, *xkms.XKMSService, http.Handler) {
	t.Helper()

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	node := barriertest.NewPrincipalNode(t)
	allow := true
	base := []Option{
		WithQRDBClient(func() *qrdbsdk.Client { return node.Client() }),
		WithServiceContext(node.ServiceContext),
		WithWebAuthnConfig(&config.WebAuthnConfig{
			RPID:                    "example.com",
			RPOrigins:               []string{"https://example.com"},
			AllowPublicRegistration: &allow,
		}),
		WithNodeUsers(node),
	}
	m, err := NewModule(func() *xkms.XKMSService { return svc }, append(base, opts...)...)
	require.NoError(t, err)

	reg, recs := newCaptureRegistrar()
	m.RegisterHTTP(reg)
	router := chi.NewRouter()
	for _, rec := range *recs {
		router.Method(rec.method, rec.pattern, rec.handler)
	}
	return m, svc, router
}

func serveJSON(t *testing.T, h http.Handler, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	raw := []byte("{}")
	if payload != nil {
		var err error
		raw, err = json.Marshal(payload)
		require.NoError(t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestModuleHost_NodeUsers_WebAuthnBeginOverAuthNode is ruling 973 on the
// apimodule host path: without WithNodeUsers the ceremony's user lookup ran
// through the node client with the anonymous request context and answered
// 500 "qrdb/auth: unauthenticated".
func TestModuleHost_NodeUsers_WebAuthnBeginOverAuthNode(t *testing.T) {
	m, _, h := nodeHostedModule(t)

	// Registration is invite-only by default: the anonymous begin is the
	// documented refusal, never an unauthenticated node error.
	w := serveJSON(t, h, http.MethodPost, "/api/v1/webauthn/registration/begin", map[string]string{
		"email":        "passkey-user@example.com",
		"display_name": "Passkey User",
	})
	require.Equal(t, http.StatusForbidden, w.Code, "anonymous registration/begin: %s", w.Body.String())
	require.Contains(t, w.Body.String(), "registration_refused")
	require.NotContains(t, w.Body.String(), "unauthenticated")

	// The invite's begin looks the user up on the node's user service.
	invite := pendingUserInvite(t, m, h, "passkey-user")
	w = serveJSON(t, h, http.MethodPost, invite+"/fido2/begin", nil)
	require.Equal(t, http.StatusOK, w.Code, "invite fido2/begin: %s", w.Body.String())
	require.NotContains(t, w.Body.String(), "unauthenticated")
}

// pendingUserInvite builds the module host, creates a pending user through
// the node's user service and returns the path of a fresh invite for it.
func pendingUserInvite(t *testing.T, m *Module, h http.Handler, username string) string {
	t.Helper()
	// The first request builds the host (and composes its stores).
	w := serveJSON(t, h, http.MethodGet, "/api/v1/invites/"+qrdbsdk.SystemTenantID+"/not-a-token", nil)
	require.NotEqual(t, http.StatusInternalServerError, w.Code, w.Body.String())
	stores := m.HostStores()
	require.NotNil(t, stores, "the module host composes its stores on first use")
	require.NotNil(t, stores.Invite, "invite store: %v", stores.Disabled)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	user, err := auth.NewNodeUserClient(m.nodeUsers).CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: username,
		Email:    username + "@example.com",
		Name:     username,
		Pending:  true,
	})
	require.NoError(t, err)
	token, _, err := stores.Invite.Create(ctx, strconv.FormatUint(user.ID, 10), qrdbsdk.SystemTenantID, time.Hour)
	require.NoError(t, err)
	return "/api/v1/invites/" + qrdbsdk.SystemTenantID + "/" + token
}

// TestModuleHost_WebAuthnPrincipalHoldsTheUsersGrant checks a self-built module host leaves the service principal main's users grant and no delete.
func TestModuleHost_WebAuthnPrincipalHoldsTheUsersGrant(t *testing.T) {
	m, _, h := nodeHostedModule(t)
	// Registration still works through the invite path: the ceremony reaches
	// users through the node's user service, not the principal's grant.
	invite := pendingUserInvite(t, m, h, "principal-check")
	w := serveJSON(t, h, http.MethodPost, invite+"/fido2/begin", nil)
	require.Equal(t, http.StatusOK, w.Code, "invite fido2/begin: %s", w.Body.String())

	// The daemon principal holds no users permission: its service context is
	// denied a raw users read.
	node := barriertest.NewPrincipalNode(t)
	ctx, err := node.ServiceContext(context.Background())
	require.NoError(t, err)
	var denied *qrdbsdk.PermissionDeniedError
	_, err = node.Client().Users().GetUserByEmail(ctx, "system", "nobody@example.com")
	require.ErrorAs(t, err, &denied, "the service principal reads no users")
	for _, p := range []qrdbsdk.Permission{"users:create", "users:read", "users:update", "users:delete"} {
		require.False(t, qrdbsdk.HasPermissionRoleGrant(serviceprincipal.Name, p), "the service principal holds no %s", p)
	}
}

// TestModuleHost_NodeUsers_FreshInviteRedeemsOverAuthNode is ruling 973 on
// the apimodule host path: without WithNodeUsers a fresh invite's user read
// ran with the anonymous request context and the invite answered 404.
func TestModuleHost_NodeUsers_FreshInviteRedeemsOverAuthNode(t *testing.T) {
	m, svc, h := nodeHostedModule(t)

	// The first request builds the host (and composes its stores).
	w := serveJSON(t, h, http.MethodGet, "/api/v1/invites/"+qrdbsdk.SystemTenantID+"/not-a-token", nil)
	require.NotEqual(t, http.StatusInternalServerError, w.Code, w.Body.String())
	stores := m.HostStores()
	require.NotNil(t, stores, "the module host composes its stores on first use")
	require.NotNil(t, stores.Invite, "invite store: %v", stores.Disabled)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	users := auth.NewNodeUserClient(m.nodeUsers)
	user, err := users.CreateUser(ctx, &qrdbtransport.CreateUserRequest{
		Username: "invitee",
		Email:    "invitee@example.com",
		Name:     "Invitee",
		// Pending, as xkms CreateUser makes an invited user: invite
		// registration refuses a user that is already active.
		Pending: true,
	})
	require.NoError(t, err)
	token, _, err := stores.Invite.Create(ctx, strconv.FormatUint(user.ID, 10), qrdbsdk.SystemTenantID, time.Hour)
	require.NoError(t, err)
	require.NotNil(t, svc)

	w = serveJSON(t, h, http.MethodGet, "/api/v1/invites/"+qrdbsdk.SystemTenantID+"/"+token, nil)
	require.Equal(t, http.StatusOK, w.Code, "fresh invite lookup: %s", w.Body.String())

	w = serveJSON(t, h, http.MethodPost, "/api/v1/invites/"+qrdbsdk.SystemTenantID+"/"+token+"/fido2/begin", nil)
	require.Equal(t, http.StatusOK, w.Code, "fresh invite fido2/begin: %s", w.Body.String())
}
