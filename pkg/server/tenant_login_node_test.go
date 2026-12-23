// Copyright (c) 2025 Jeremy Hahn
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

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// publicKeyOptions returns the inner "publicKey" member of a WebAuthn
// options document (CredentialCreation / CredentialAssertion), which is
// what virtualwebauthn parses.
func publicKeyOptions(t *testing.T, optionsJSON string) string {
	t.Helper()
	var wrapped map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(optionsJSON), &wrapped))
	inner, ok := wrapped["publicKey"]
	require.True(t, ok, "options carry a publicKey member: %s", optionsJSON)
	return string(inner)
}

// tenantLoginNode is a running embedded RBAC node with tenants tenant-b and
// tenant-c and a pending tenant-b user "bea" holding an invitation.
type tenantLoginNode struct {
	server      *Server
	svc         *xkms.XKMSService
	inviteToken string
}

const tenantLoginEmail = "bea@example.com"

// newTenantLoginNode starts the embedded node of the go-xkms#2319
// acceptance tests and mints the tenant-b invitation.
func newTenantLoginNode(t *testing.T) *tenantLoginNode {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	cfg.Auth.EnableRBAC = true
	cfg.WebAuthn = &config.WebAuthnConfig{
		Enabled:       true,
		RPID:          "localhost",
		RPDisplayName: "Test",
		RPOrigins:     []string{"https://localhost"},
	}

	server, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Shutdown() })
	require.True(t, server.nodeSealEnabled, "node-seal flip must engage so tenant lookups are real")

	svc := server.XKMSService()
	require.NotNil(t, svc)

	// Tenant and user creation need a system administrator under RBAC.
	ctx := context.Background()
	adminCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "e2e-operator",
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	}), qrdbsdk.SystemTenantID)
	for _, id := range []string{"tenant-b", "tenant-c"} {
		_, err := svc.CreateTenant(adminCtx, &transport.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: testutil.FirstAdminCertPEM(), ID: id, Name: id})
		require.NoError(t, err, "CreateTenant %s", id)
	}

	// A system caller may not create users inside another tenant, so the
	// invitation is minted by tenant-b's own administrator.
	tenantAdminCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "tenant-b-operator",
		TenantID: "tenant-b",
		Roles:    []string{qrdbsdk.SystemRoleID("tenant-b", qrdbsdk.RoleNameAdmin)},
	}), "tenant-b")
	created, err := svc.CreateUser(tenantAdminCtx, &transport.CreateUserRequest{
		Username:    "bea",
		Email:       tenantLoginEmail,
		DisplayName: "Bea",
		TenantID:    "tenant-b",
	})
	require.NoError(t, err)
	require.NotNil(t, created.Invite, "a tenant user is created pending with an invitation")
	return &tenantLoginNode{server: server, svc: svc, inviteToken: created.Invite.Token}
}

// TestTenantLogin_EmbeddedNodeCeremonyLookups pins the ceremony identity
// (Codex round 2 on #2387): the unauthenticated invite verbs read the
// tenant-b account on an RBAC node, while an admin verb on the same plain
// context stays refused, so the ceremony identity never reaches it.
func TestTenantLogin_EmbeddedNodeCeremonyLookups(t *testing.T) {
	node := newTenantLoginNode(t)
	ctx := context.Background()

	invite, err := node.svc.GetInvite(ctx, &transport.GetInviteRequest{TenantID: "tenant-b", Token: node.inviteToken})
	require.NoError(t, err)
	require.Equal(t, tenantLoginEmail, invite.Email)

	begin, err := node.svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    node.inviteToken,
	})
	require.NoError(t, err)
	require.NotEmpty(t, begin.SessionID)

	_, err = node.svc.GetUser(ctx, "bea")
	require.Error(t, err, "an admin verb on an unauthenticated context must stay refused")
}


// TestTenantLogin_EmbeddedNodeOtherTenantRefused is the cross-tenant negative
// of the ceremony lookups (go-xkms#2335) on a real embedded RBAC node: the
// tenant-b invitation is unusable when the invite verbs name another tenant
// or the system tenant, a finish naming another tenant spends nothing, and
// another tenant's administrator cannot read the tenant-b user.
func TestTenantLogin_EmbeddedNodeOtherTenantRefused(t *testing.T) {
	node := newTenantLoginNode(t)
	svc, inviteToken := node.svc, node.inviteToken
	ctx := context.Background()

	for _, tenantID := range []string{"tenant-c", "", qrdbsdk.SystemTenantID} {
		_, err := svc.GetInvite(ctx, &transport.GetInviteRequest{TenantID: tenantID, Token: inviteToken})
		require.ErrorIs(t, err, xkms.ErrInviteUnusable, "GetInvite naming %q", tenantID)

		_, err = svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{TenantID: tenantID, Token: inviteToken})
		require.ErrorIs(t, err, xkms.ErrInviteUnusable, "BeginInviteRegistration naming %q", tenantID)
	}

	// A ceremony begun through tenant-b and finished naming tenant-c is
	// refused and leaves the invitation unspent: tenant-b still enrols with it.
	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	begin, err := svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{TenantID: "tenant-b", Token: inviteToken})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	attestation := virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts)

	_, err = svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-c",
		Token:           inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: attestation,
	})
	require.ErrorIs(t, err, xkms.ErrInviteUnusable, "a tenant-b invitation must not finish naming tenant-c")

	finished, err := svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: attestation,
	})
	require.NoError(t, err, "the refused finish must not spend the invitation")
	require.NotZero(t, finished.UserID)

	// Node users are tenant-scoped: tenant-c's administrator cannot read
	// tenant-b's user, while tenant-b's administrator can.
	adminOf := func(tenantID string) context.Context {
		return qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
			Subject:  tenantID + "-operator",
			TenantID: tenantID,
			Roles:    []string{qrdbsdk.SystemRoleID(tenantID, qrdbsdk.RoleNameAdmin)},
		}), tenantID)
	}
	_, err = svc.GetUser(adminOf("tenant-b"), "bea")
	require.NoError(t, err, "tenant-b's administrator reads its own user")
	_, err = svc.GetUser(adminOf("tenant-c"), "bea")
	require.Error(t, err, "tenant-c's administrator must not read a tenant-b user")
}

// TestTenantLogin_EmbeddedNodeInvitation is the go-xkms#2319 acceptance test
// over a real embedded qrdb node with RBAC on: a tenant-b invitation enrols
// through tenant-b's relying party, an email login naming tenant-b (as
// xkmsctl sends it) mints a tenant-b token, and the same login
// naming another tenant gets decoy options whose finish fails.
func TestTenantLogin_EmbeddedNodeInvitation(t *testing.T) {
	node := newTenantLoginNode(t)
	server, svc, inviteToken := node.server, node.svc, node.inviteToken
	const email = tenantLoginEmail
	// The login and invite verbs are unauthenticated and run on a plain context.
	ctx := context.Background()

	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	// Enrol through the invitation verbs, naming tenant-b.
	begin, err := svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	attestation := virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts)
	finished, err := svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: attestation,
	})
	require.NoError(t, err)
	require.NotZero(t, finished.UserID)
	authn.AddCredential(cred)
	authn.Options.UserHandle = []byte(attOpts.UserID)

	login := func(tenantID string) (*transport.FinishAuthenticationResponse, error) {
		t.Helper()
		b, err := svc.BeginAuthentication(ctx, &transport.BeginAuthenticationRequest{Email: email, TenantID: tenantID})
		require.NoError(t, err, "begin naming %q answers with options, never an error", tenantID)
		asOpts, err := virtualwebauthn.ParseAssertionOptions(publicKeyOptions(t, b.OptionsJSON))
		require.NoError(t, err)
		assertion := virtualwebauthn.CreateAssertionResponse(rp, authn, cred, *asOpts)
		return svc.FinishAuthentication(ctx, &transport.FinishAuthenticationRequest{
			SessionID:     b.SessionID,
			Email:         email,
			AssertionJSON: assertion,
			TenantID:      tenantID,
		})
	}

	// (a) The login naming tenant-b mints a tenant-b token. Token is the
	// bare access JWT the relying party's token adapter mints.
	ok, err := login("tenant-b")
	require.NoError(t, err)
	require.True(t, ok.Success)
	require.NotEmpty(t, ok.Token)

	issuer := server.tokenIssuer
	require.NotNil(t, issuer)
	jwtAuth, err := auth.NewJWTAuthenticator(&auth.JWTConfig{
		PublicKey:  issuer.PublicKey(),
		Issuer:     issuer.IssuerName(),
		Audience:   issuer.Audience(),
		HeaderName: "Authorization",
	})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+ok.Token)
	id, err := jwtAuth.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.Equal(t, "tenant-b", id.TenantID)

	// (a') The pair the browser lane mints for that login refreshes: the
	// refresh re-check resolves the tenant-b subject through the
	// tenant-confined user client, not the system service principal that
	// may not read tenant-b's users. The same subject claimed for another
	// tenant is refused.
	browserIdentity := func(tenantID string) *auth.Identity {
		return &auth.Identity{
			Subject:  base64.RawURLEncoding.EncodeToString(webauthn.HandleFromUserID(finished.UserID)),
			TenantID: tenantID,
			Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle},
		}
	}
	pair, err := issuer.Mint(ctx, browserIdentity("tenant-b"))
	require.NoError(t, err)
	refreshed, err := issuer.Refresh(ctx, pair.RefreshToken)
	require.NoError(t, err, "a tenant browser login's refresh must succeed on the embedded node")
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	id, err = jwtAuth.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.Equal(t, "tenant-b", id.TenantID)
	require.Equal(t, "bea", id.Metadata["username"])

	foreign, err := issuer.Mint(ctx, browserIdentity("tenant-c"))
	require.NoError(t, err)
	_, err = issuer.Refresh(ctx, foreign.RefreshToken)
	require.Error(t, err, "a tenant-b subject claimed for tenant-c must not refresh")

	// (b) The same login naming another tenant, or the system tenant, gets
	// decoy options and a finish that fails like a wrong assertion.
	for _, other := range []string{"tenant-c", "system"} {
		resp, err := login(other)
		require.Error(t, err, "login naming %q must be refused", other)
		if resp != nil {
			require.False(t, resp.Success)
			require.Empty(t, strings.TrimSpace(resp.Token))
		}
	}

	// (c) A tenant that is no longer active stops refreshing: rotation
	// checks the tenant's admission, its record status, as login does, and
	// a record that cannot be read refuses too.
	for name, records := range map[string]statusRecords{
		"suspended":   {status: transport.TenantStatusSuspended},
		"deleted":     {status: transport.TenantStatusDeleted},
		"read failed": {err: errors.New("tenant record store unavailable")},
	} {
		svc.SetTenantRecords(statusRecords{status: transport.TenantStatusActive})
		live, err := issuer.Mint(ctx, browserIdentity("tenant-b"))
		require.NoError(t, err)
		svc.SetTenantRecords(records)
		_, err = issuer.Refresh(ctx, live.RefreshToken)
		require.Error(t, err, "a %s tenant's session must not refresh", name)
	}
}

// statusRecords answers every tenant record with one status, or err.
type statusRecords struct {
	xkms.TenantRecords
	status string
	err    error
}

func (r statusRecords) TenantRecord(context.Context, string) (*transport.TenantRecord, error) {
	if r.err != nil {
		return nil, r.err
	}
	return &transport.TenantRecord{Status: r.status}, nil
}

// TestTenantLogin_EmbeddedNodeBrowserHandleAndDiscoverable drives the two
// login modes only the browser routes offer — by user handle and
// discoverable (no account named) — through the WebAuthn HTTP handler the
// REST server mounts, on the RBAC-enforcing embedded node, after an
// invitation enrolment. Each mints a tenant-b token naming tenant-b; the
// same ceremony routed to tenant-c is refused.
func TestTenantLogin_EmbeddedNodeBrowserHandleAndDiscoverable(t *testing.T) {
	node := newTenantLoginNode(t)
	server, svc := node.server, node.svc
	ctx := context.Background()

	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)

	begin, err := svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    node.inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	finished, err := svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           node.inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts),
	})
	require.NoError(t, err)
	authn.AddCredential(cred)
	authn.Options.UserHandle = []byte(attOpts.UserID)

	require.NotNil(t, server.webauthnTenants, "the embedded node builds the tenant router")
	h := webauthnhttp.NewHandler(server.webauthnService).WithTenants(server.webauthnTenants)

	issuer := server.tokenIssuer
	require.NotNil(t, issuer)
	jwtAuth, err := auth.NewJWTAuthenticator(&auth.JWTConfig{
		PublicKey:  issuer.PublicKey(),
		Issuer:     issuer.IssuerName(),
		Audience:   issuer.Audience(),
		HeaderName: "Authorization",
	})
	require.NoError(t, err)

	handle := base64.RawURLEncoding.EncodeToString(webauthn.HandleFromUserID(finished.UserID))
	// login runs begin and finish on the browser routes; body is the begin
	// request, and the finish names the same tenant in X-Tenant-Id.
	login := func(tenantID string, body map[string]string) (*httptest.ResponseRecorder, webauthnhttp.AuthResponse) {
		t.Helper()
		body["tenant_id"] = tenantID
		raw, err := json.Marshal(body)
		require.NoError(t, err)
		rec := httptest.NewRecorder()
		h.BeginLogin(rec, httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin", strings.NewReader(string(raw))))
		require.Equal(t, http.StatusOK, rec.Code, "begin on %q answers with options: %s", tenantID, rec.Body.String())
		sessionID := rec.Header().Get(webauthnhttp.HeaderSessionID)
		require.NotEmpty(t, sessionID)
		asOpts, err := virtualwebauthn.ParseAssertionOptions(publicKeyOptions(t, rec.Body.String()))
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/finish",
			strings.NewReader(virtualwebauthn.CreateAssertionResponse(rp, authn, cred, *asOpts)))
		req.Header.Set(webauthnhttp.HeaderSessionID, sessionID)
		req.Header.Set(webauthnhttp.HeaderTenantID, tenantID)
		rec = httptest.NewRecorder()
		h.FinishLogin(rec, req)
		var resp webauthnhttp.AuthResponse
		if rec.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		}
		return rec, resp
	}

	modes := map[string]func() map[string]string{
		"handle":       func() map[string]string { return map[string]string{"user_id": handle} },
		"discoverable": func() map[string]string { return map[string]string{} },
	}
	for name, body := range modes {
		t.Run(name, func(t *testing.T) {
			rec, ok := login("tenant-b", body())
			require.Equal(t, http.StatusOK, rec.Code, "tenant-b %s login: %s", name, rec.Body.String())
			require.NotEmpty(t, ok.Token)
			require.Equal(t, handle, ok.UserID)
			req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
			req.Header.Set("Authorization", "Bearer "+ok.Token)
			id, err := jwtAuth.AuthenticateHTTP(req)
			require.NoError(t, err)
			require.Equal(t, "tenant-b", id.TenantID, "the %s login mints a tenant-b token", name)

			rec, refused := login("tenant-c", body())
			require.NotEqual(t, http.StatusOK, rec.Code, "a tenant-b credential must not log in to tenant-c by %s", name)
			require.Empty(t, refused.Token)
		})
	}
}
