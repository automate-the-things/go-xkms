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

package rest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// newAuthNode builds an auth-enabled qrdb node with go-xkms's service
// principal, as xkmsd runs it.
func newAuthNode(t *testing.T) *qrdbnode.Node {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false

	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	return node
}

// openWebAuthnConfig is the example.com relying party with public registration on.
func openWebAuthnConfig() *webauthn.Config {
	allow := true
	return rest.WebAuthnConfigFromXKMS(&config.WebAuthnConfig{
		RPID:                    "example.com",
		RPOrigins:               []string{"https://example.com"},
		AllowPublicRegistration: &allow,
	})
}

// buildXKMSDWebAuthnService builds the WebAuthn service the way xkmsd does
// (pkg/server initializeWebAuthnService) over an auth-enabled node.
func buildXKMSDWebAuthnService(t *testing.T, node *qrdbnode.Node) (*webauthn.Service, *token.Issuer, *atomic.Int32) {
	t.Helper()
	ds, err := datastore.New(node.Client(), config.DatastoreConfig{}, datastore.WithCallContext(node.ServiceContext))
	require.NoError(t, err)
	var binds atomic.Int32
	issuer, err := rest.BuildTokenIssuer(context.Background(), rest.TokenIssuerParams{
		Backend:     xkmsmocks.NewMockKeyStore(),
		BackendName: "test",
		QRDBClient:  ds.Client(),
		NodeUsers:   node,
		CallContext: func(ctx context.Context) (context.Context, error) {
			binds.Add(1)
			return node.ServiceContext(ctx)
		},
	})
	require.NoError(t, err)
	svc, err := rest.BuildWebAuthnService(rest.WebAuthnServiceParams{
		Config:      openWebAuthnConfig(),
		QRDBClient:  ds.Client(),
		DAOFactory:  ds.DAOFactory(),
		NodeUsers:   node,
		TenantID:    rest.DefaultWebAuthnTenant,
		CallContext: node.ServiceContext,
		TokenIssuer: issuer,
	})
	require.NoError(t, err)
	return svc, issuer, &binds
}

// TestBuildWebAuthnService_AnonymousRegistrationOnAuthNode drives an open
// sign-up (no caller identity) through the REST handler against an
// auth-enabled node: the ceremony refuses to create an account anonymously.
func TestBuildWebAuthnService_AnonymousRegistrationOnAuthNode(t *testing.T) {
	node := newAuthNode(t)
	svc, _, _ := buildXKMSDWebAuthnService(t, node)
	handler := webauthnhttp.NewHandler(svc)

	beginBody, err := json.Marshal(map[string]string{"email": "anon@example.com", "display_name": "Anon"})
	require.NoError(t, err)
	beginRec := httptest.NewRecorder()
	beginReq := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/registration/begin", bytes.NewReader(beginBody))
	beginReq.Header.Set("Content-Type", "application/json")
	handler.BeginRegistration(beginRec, beginReq)
	require.Equal(t, http.StatusForbidden, beginRec.Code, "begin body: %s", beginRec.Body.String())
	require.Empty(t, beginRec.Header().Get(webauthnhttp.HeaderSessionID))
}

// TestBuildWebAuthnService_InviteEnrolmentMintsOnAuthNode enrols a passkey on
// an administrator-provisioned pending account through the node's user
// service, then logs in through the REST handler: the minted tokens and the
// refresh run on the service context.
func TestBuildWebAuthnService_InviteEnrolmentMintsOnAuthNode(t *testing.T) {
	ctx := context.Background()
	node := newAuthNode(t)
	svc, issuer, binds := buildXKMSDWebAuthnService(t, node)
	handler := webauthnhttp.NewHandler(svc)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/webauthn/login/begin", handler.BeginLogin)
	mux.HandleFunc("/api/v1/webauthn/login/finish", handler.FinishLogin)

	// The auth-enabled node refuses a refresh-store write off the service context.
	unbound, err := token.NewQRDBRefreshStore(node.Client().KV())
	require.NoError(t, err)
	require.Error(t, unbound.Save(ctx, &token.Record{JTI: "control", Family: "control", Subject: "control", ExpiresAt: 1 << 40}))

	const email = "invitee@example.com"
	authenticator, user := enrolInvitedPasskey(t, node, svc, email)

	before := binds.Load()
	finishRec := loginWithPasskey(t, mux, email, authenticator, user)
	require.Equal(t, http.StatusOK, finishRec.Code, "login finish body: %s", finishRec.Body.String())

	var resp webauthnhttp.AuthResponse
	require.NoError(t, json.Unmarshal(finishRec.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Token)
	require.NotEmpty(t, resp.RefreshToken)
	require.NotEmpty(t, resp.UserID)
	require.Greater(t, binds.Load(), before, "the refresh store's save must run on the service context")

	afterLogin := binds.Load()
	pair, err := issuer.Refresh(ctx, resp.RefreshToken)
	require.NoError(t, err)
	require.NotEmpty(t, pair.AccessToken)
	require.NotEmpty(t, pair.RefreshToken)
	require.Greater(t, binds.Load(), afterLogin, "refresh must run on the service context")

	require.NoError(t, issuer.Revoke(ctx, pair.RefreshToken))
	_, err = issuer.Refresh(ctx, pair.RefreshToken)
	var revoked *token.RefreshRevokedError
	require.ErrorAs(t, err, &revoked)
}

// enrolInvitedPasskey provisions a pending account for email through the
// node's user service, enrols a passkey on it through svc's invite ceremony
// and redeems the invitation, which activates the account.
func enrolInvitedPasskey(t *testing.T, node *qrdbnode.Node, svc *webauthn.Service, email string) (*webauthn.MockAuthenticator, webauthn.User) {
	t.Helper()
	ctx := context.Background()
	pending, err := node.UserService().CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username: email,
		Email:    email,
		Name:     email,
		TenantID: rest.DefaultWebAuthnTenant,
		Pending:  true,
	})
	require.NoError(t, err)
	handle := webauthn.HandleFromUserID(pending.ID)

	authenticator, err := webauthn.NewMockAuthenticator("example.com")
	require.NoError(t, err)
	options, sessionID, err := svc.BeginInviteRegistration(ctx, handle)
	require.NoError(t, err)
	attestation, err := authenticator.CreateAttestationObject(options.Response.Challenge, handle, "https://example.com")
	require.NoError(t, err)
	user, err := svc.FinishInviteRegistration(ctx, sessionID, handle, attestation)
	require.NoError(t, err)
	_, err = auth.NewNodeUserClient(node).ActivatePendingUser(qrdbsdk.ContextWithTenant(ctx, rest.DefaultWebAuthnTenant), rest.DefaultWebAuthnTenant, pending.ID)
	require.NoError(t, err)
	return authenticator, user
}

// loginWithPasskey runs the WebAuthn login ceremony for email through h's
// public routes and returns the finish response.
func loginWithPasskey(t *testing.T, h http.Handler, email string, authenticator *webauthn.MockAuthenticator, user webauthn.User) *httptest.ResponseRecorder {
	t.Helper()
	loginBody, err := json.Marshal(map[string]string{"email": email})
	require.NoError(t, err)
	beginRec := httptest.NewRecorder()
	beginReq := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin", bytes.NewReader(loginBody))
	beginReq.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(beginRec, beginReq)
	require.Equal(t, http.StatusOK, beginRec.Code, "login begin body: %s", beginRec.Body.String())
	loginSession := beginRec.Header().Get(webauthnhttp.HeaderSessionID)
	require.NotEmpty(t, loginSession)
	var options protocol.CredentialAssertion
	require.NoError(t, json.Unmarshal(beginRec.Body.Bytes(), &options))

	assertion, err := authenticator.CreateAssertionResponse(options.Response.Challenge, user.WebAuthnID(), "https://example.com")
	require.NoError(t, err)
	finishBody, err := json.Marshal(assertion.Raw)
	require.NoError(t, err)
	finishRec := httptest.NewRecorder()
	finishReq := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/finish", bytes.NewReader(finishBody))
	finishReq.Header.Set("Content-Type", "application/json")
	finishReq.Header.Set(webauthnhttp.HeaderSessionID, loginSession)
	h.ServeHTTP(finishRec, finishReq)
	return finishRec
}
