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

package rest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/internal/passkeyreg"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	pkgwebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
	webauthnhttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// followerCredentials is a passkey store on a node that is not the leader: it
// reads, and refuses to save a new passkey.
type followerCredentials struct {
	pkgwebauthn.CredentialStore
}

func (followerCredentials) Save(context.Context, *pkgwebauthn.Credential) error {
	return errNotLeaderTest()
}

// followerTokens is a token generator on a node that is not the leader, which
// cannot save the refresh token.
type followerTokens struct{}

func (followerTokens) GenerateToken(context.Context, pkgwebauthn.User) (string, error) {
	return "", errNotLeaderTest()
}

// followerAccounts is an account store on a node that lost the leadership after
// the passkey was saved: it refuses to save an account that has one.
type followerAccounts struct {
	pkgwebauthn.UserStore
}

// TenantID names the tenant the relying party serves, as the account stores do.
func (followerAccounts) TenantID() string { return webauthntest.TenantID }

func (followerAccounts) Save(context.Context, pkgwebauthn.User) error {
	return errNotLeaderTest()
}

// newFollowerWebAuthn builds a relying party for rpID on stores whose passkey
// store refuses every new passkey.
func newFollowerWebAuthn(t *testing.T, rpID string, stores *webauthntest.Stores) *pkgwebauthn.Service {
	t.Helper()
	return newRegistrationWebAuthn(t, rpID, stores.Users, followerCredentials{CredentialStore: stores.Credentials}, nil)
}

// newRegistrationWebAuthn builds a relying party for rpID that allows public
// registration.
func newRegistrationWebAuthn(t *testing.T, rpID string, users pkgwebauthn.UserStore, creds pkgwebauthn.CredentialStore, tokens pkgwebauthn.JWTGenerator) *pkgwebauthn.Service {
	t.Helper()
	allowRegistration := true
	wa, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID: rpID, RPDisplayName: "xkms test", RPOrigins: []string{"https://" + rpID},
			AllowPublicRegistration: &allowRegistration,
		},
		UserStore:       users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: creds,
		JWTGenerator:    tokens,
	})
	require.NoError(t, err)
	return wa
}

// postToFollower sends body to h through a writer that can name the leader.
func postToFollower(h http.Handler, path, body string) *httptest.ResponseRecorder {
	return serveOnFollower(h, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
}

// serveOnFollower serves req with h through a writer that can name the leader.
func serveOnFollower(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(&errorLogWriter{
		ResponseWriter: rec,
		logger:         slog.New(slog.DiscardHandler),
		request:        req,
		leader:         &scriptedLeader{addr: "10.0.0.2:8443"},
	}, req)
	return rec
}

// assertStartAgain checks the answer to a request whose one-time value is
// used up: a conflict that names no leader.
func assertStartAgain(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assertNoLeaderNamed(t, rec)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "start again")
}

// finishPasskey begins a passkey ceremony for rpID under path, answers it with
// a virtual authenticator and returns the answer to the finish request.
func finishPasskey(t *testing.T, h http.Handler, rpID, path, beginBody string) *httptest.ResponseRecorder {
	t.Helper()
	return finishPasskeyOf(t, h, rpID, path, beginBody, newPasskey())
}

// newPasskey returns a virtual authenticator with a new passkey.
func newPasskey() sdkLoginAuthenticator {
	return sdkLoginAuthenticator{
		authn: virtualwebauthn.NewAuthenticator(),
		cred:  virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeRSA),
	}
}

// finishPasskeyOf is finishPasskey with the passkey of a. It speaks the form of
// the browser route where the answer to begin carries the session in a header.
func finishPasskeyOf(t *testing.T, h http.Handler, rpID, path, beginBody string, a sdkLoginAuthenticator) *httptest.ResponseRecorder {
	t.Helper()
	rec := postToFollower(h, path+"/begin", beginBody)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var ceremony struct {
		SessionID   string `json:"session_id"`
		OptionsJSON string `json:"options_json"`
	}
	browserSession := rec.Header().Get(webauthnhttp.HeaderSessionID)
	if browserSession != "" {
		ceremony.OptionsJSON = rec.Body.String()
	} else {
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ceremony))
	}

	var creation protocol.CredentialCreation
	require.NoError(t, json.Unmarshal([]byte(ceremony.OptionsJSON), &creation))
	options, err := json.Marshal(creation.Response)
	require.NoError(t, err)
	parsed, err := virtualwebauthn.ParseAttestationOptions(string(options))
	require.NoError(t, err)

	rp := virtualwebauthn.RelyingParty{Name: "xkms test", ID: rpID, Origin: "https://" + rpID}
	attestation := virtualwebauthn.CreateAttestationResponse(rp, a.authn, a.cred, *parsed)
	if browserSession != "" {
		req := httptest.NewRequest(http.MethodPost, path+"/finish", strings.NewReader(attestation))
		req.Header.Set(webauthnhttp.HeaderSessionID, browserSession)
		return serveOnFollower(h, req)
	}
	body, err := json.Marshal(map[string]string{
		"session_id":       ceremony.SessionID,
		"attestation_json": attestation,
	})
	require.NoError(t, err)
	return postToFollower(h, path+"/finish", string(body))
}

// assertConflict checks for a conflict that names no leader and says answer.
func assertConflict(t *testing.T, rec *httptest.ResponseRecorder, answer string) {
	t.Helper()
	assertNoLeaderNamed(t, rec)
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), answer)
}

// TestPasskeyRegistration_FollowerNamesTheStepLeft checks the SDK and the
// browser registration route on a follower: the ceremony lives in this node's
// memory and is used up, so the leader could not finish it. Each answer is
// followed to the end of the step that it names.
func TestPasskeyRegistration_FollowerNamesTheStepLeft(t *testing.T) {
	const (
		rpID  = "example.com"
		begin = `{"email":"` + tenantLoginEmail + `","display_name":"Bea"}`
	)
	mount := func(t *testing.T, wa *pkgwebauthn.Service) *chi.Mux {
		mux := setupFIDO2HandlerTest(t, wa)
		mux.Route("/webauthn/browser", func(r chi.Router) {
			webauthnhttp.MountChi(r, webauthnhttp.NewHandler(wa).WithLogger(slog.New(slog.DiscardHandler)))
		})
		return mux
	}
	for name, path := range map[string]string{
		"sdk":     "/webauthn/sdk/registration",
		"browser": "/webauthn/browser/registration",
	} {
		t.Run(name+" passkey not saved", func(t *testing.T) {
			stores := webauthntest.NewStores(t)
			follower := mount(t, newFollowerWebAuthn(t, rpID, stores))
			assertConflict(t, finishPasskey(t, follower, rpID, path, begin), passkeyreg.NotSaved)

			// The caller alone cannot register again, on the leader either.
			leader := mount(t, newRegistrationWebAuthn(t, rpID, stores.Users, stores.Credentials, nil))
			rec := postToFollower(leader, path+"/begin", begin)
			assert.NotEqual(t, http.StatusOK, rec.Code)
			assert.Contains(t, rec.Body.String(), pkgwebauthn.ErrRegistrationRefused.Error())

			// An administrator deletes the account.
			account, err := stores.Users.GetByEmail(t.Context(), tenantLoginEmail)
			require.NoError(t, err)
			require.NoError(t, stores.Users.Delete(t.Context(), account.WebAuthnID()))
			rec = finishPasskey(t, leader, rpID, path, begin)
			assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		})

		for failure, follower := range map[string]func(*webauthntest.Stores) *pkgwebauthn.Service{
			"account": func(s *webauthntest.Stores) *pkgwebauthn.Service {
				return newRegistrationWebAuthn(t, rpID, followerAccounts{UserStore: s.Users}, s.Credentials, nil)
			},
			"token": func(s *webauthntest.Stores) *pkgwebauthn.Service {
				return newRegistrationWebAuthn(t, rpID, s.Users, s.Credentials, followerTokens{})
			},
		} {
			t.Run(name+" passkey saved and "+failure+" not", func(t *testing.T) {
				stores := webauthntest.NewStores(t)
				passkey := newPasskey()
				assertConflict(t, finishPasskeyOf(t, mount(t, follower(stores)), rpID, path, begin, passkey), passkeyreg.NoToken)

				account, err := stores.Users.GetByEmail(t.Context(), tenantLoginEmail)
				require.NoError(t, err)
				passkey.authn.Options.UserHandle = account.WebAuthnID()
				leader := mount(t, newRegistrationWebAuthn(t, rpID, stores.Users, stores.Credentials, nil))
				rec := sdkLogin(t, leader, rpID, "", "", passkey)
				assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			})
		}
	}
}

// followerActivation refuses to activate an account, as a node does that lost
// the leadership after the passkey of an invitation was saved.
type followerActivation struct {
	qrdbtransport.UserClient
}

func (followerActivation) ActivatePending(context.Context, uint64) (*qrdbtransport.User, error) {
	return nil, errNotLeaderTest()
}

// TestInvitePasskey_FollowerNamesTheStepLeft checks the passkey of an
// invitation on a follower: the invitation starts again while the passkey is
// not saved, and an administrator replaces the account afterwards.
func TestInvitePasskey_FollowerNamesTheStepLeft(t *testing.T) {
	const rpID, email = "example.com", "new@example.com"
	f := setupInviteHandlerTest(t)
	svc, err := xkms.Get()
	require.NoError(t, err)
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	users := client.Users()
	invite := func() (path string, id uint64) {
		u, err := users.CreateUser(t.Context(), &qrdbtransport.CreateUserRequest{
			Username: email, Email: email, TenantID: webauthntest.TenantID, Pending: true,
		})
		require.NoError(t, err)
		token, _, err := f.inviteStore.Create(t.Context(), strconv.FormatUint(u.ID, 10), "", time.Hour)
		require.NoError(t, err)
		return "/invites/system/" + token + "/fido2", u.ID
	}
	stores := webauthntest.NewStoresFor(t, users)
	leader := newRegistrationWebAuthn(t, rpID, stores.Users, stores.Credentials, nil)

	svc.SetUserClients(users, &restMockRoleClient{})
	svc.SetWebAuthn(newFollowerWebAuthn(t, rpID, stores))
	path, id := invite()
	assertStartAgain(t, finishPasskey(t, f.router, rpID, path, ""))
	svc.SetWebAuthn(leader)
	rec := finishPasskey(t, f.router, rpID, path, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NoError(t, users.DeleteUser(t.Context(), id))

	for name, refuse := range map[string]func(){
		"account not saved": func() {
			svc.SetWebAuthn(newRegistrationWebAuthn(t, rpID, followerAccounts{UserStore: stores.Users}, stores.Credentials, nil))
		},
		"account not activated": func() {
			svc.SetUserClients(followerActivation{UserClient: users}, &restMockRoleClient{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, id := invite()
			refuse()
			assertConflict(t, finishPasskey(t, f.router, rpID, path, ""), passkeyreg.InvitePending)

			svc.SetUserClients(users, &restMockRoleClient{})
			svc.SetWebAuthn(leader)
			assert.NotEqual(t, http.StatusOK, postToFollower(f.router, path+"/begin", "").Code)
			require.NoError(t, users.DeleteUser(t.Context(), id))
			path, id = invite()
			rec := finishPasskey(t, f.router, rpID, path, "")
			assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.NoError(t, users.DeleteUser(t.Context(), id))
		})
	}
}

// unsureUsers refuses to activate an account with refusal, and after that
// cannot read it.
type unsureUsers struct {
	qrdbtransport.UserClient
	refusal error
	refused atomic.Bool
}

func (u *unsureUsers) ActivatePending(context.Context, uint64) (*qrdbtransport.User, error) {
	u.refused.Store(true)
	return nil, u.refusal
}

func (u *unsureUsers) GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
	if u.refused.Load() {
		return nil, errScrubMarker
	}
	return u.UserClient.GetUser(ctx, id)
}

// keptCredentials is a passkey store that cannot remove a passkey.
type keptCredentials struct {
	pkgwebauthn.CredentialStore
}

func (keptCredentials) Delete(context.Context, []byte) error { return errNotLeaderTest() }

// unreadInvites is an invitation store that fails every lookup after the first.
type unreadInvites struct {
	xkms.InviteStore
	lookups atomic.Int32
}

func (s *unreadInvites) Lookup(ctx context.Context, tenantID, token string) (*qrdbsdk.InviteEntity, error) {
	if s.lookups.Add(1) > 1 {
		return nil, errNotLeaderTest()
	}
	return s.InviteStore.Lookup(ctx, tenantID, token)
}

// TestInvitePasskey_UnconfirmedAccountIsNotToBeDeleted checks the failures of an
// invitation after which the account may be active: the answer says what is
// known, and does not have an administrator delete the account.
func TestInvitePasskey_UnconfirmedAccountIsNotToBeDeleted(t *testing.T) {
	const rpID = "example.com"
	for name, tc := range map[string]struct {
		fail   func(*testing.T, *inviteHandlerFixture, *xkms.XKMSService)
		answer string
	}{
		"invitation not read": {func(_ *testing.T, f *inviteHandlerFixture, svc *xkms.XKMSService) {
			svc.SetInviteStore(&unreadInvites{InviteStore: f.inviteStore})
		}, passkeyreg.InviteNotSaved},
		"account not read again": {func(_ *testing.T, f *inviteHandlerFixture, svc *xkms.XKMSService) {
			svc.SetUserClients(&unsureUsers{UserClient: f.users, refusal: errNotLeaderTest()}, &restMockRoleClient{})
		}, passkeyreg.InviteUnconfirmed},
		"passkey not withdrawn": {func(t *testing.T, f *inviteHandlerFixture, svc *xkms.XKMSService) {
			stores := webauthntest.NewStoresFor(t, f.users)
			svc.SetWebAuthn(newRegistrationWebAuthn(t, rpID, stores.Users, keptCredentials{CredentialStore: stores.Credentials}, nil))
			svc.SetUserClients(&unsureUsers{UserClient: f.users, refusal: &qrdbtransport.AccountNotPendingError{ID: f.userID}}, &restMockRoleClient{})
		}, passkeyreg.InviteNotWithdrawn},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupInviteHandlerTest(t)
			svc, err := xkms.Get()
			require.NoError(t, err)
			tc.fail(t, f, svc)

			rec := finishPasskey(t, f.router, rpID, "/invites/system/"+f.token(t)+"/fido2", "")
			assertConflict(t, rec, tc.answer)
			assert.NotContains(t, rec.Body.String(), "delete")
		})
	}
}

// TestInviteErrorLog_CarriesNoToken checks the log line of a failed invitation
// request: the invitation is still open, so the line names the route and not
// the token in its path.
func TestInviteErrorLog_CarriesNoToken(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		route  string
		call   func(*testing.T, *inviteHandlerFixture, http.Handler, string) *httptest.ResponseRecorder
	}{
		"finish refused on a follower": {
			http.StatusConflict, "/api/v1/invites/{tenant_id}/{token}/fido2/finish",
			func(t *testing.T, f *inviteHandlerFixture, h http.Handler, path string) *httptest.ResponseRecorder {
				svc, err := xkms.Get()
				require.NoError(t, err)
				svc.SetWebAuthn(newFollowerWebAuthn(t, "example.com", webauthntest.NewStoresFor(t, f.users)))
				return finishPasskey(t, h, "example.com", path, "")
			},
		},
		"begin failed": {
			http.StatusInternalServerError, "/api/v1/invites/{tenant_id}/{token}/fido2/begin",
			func(_ *testing.T, f *inviteHandlerFixture, h http.Handler, path string) *httptest.ResponseRecorder {
				f.users.getUserByEmail = func(context.Context, string, string) (*qrdbtransport.User, error) {
					return nil, errScrubMarker
				}
				return postToFollower(h, path+"/begin", "")
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			f := setupInviteHandlerTest(t)
			s := &Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}
			router := chi.NewRouter()
			router.Use(s.errorLogMiddleware())
			router.Mount("/api/v1", f.router)
			token := f.token(t)

			rec := tc.call(t, f, router, "/api/v1/invites/system/"+token+"/fido2")
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Contains(t, logs.String(), withheldErrorLogMessage)
			assert.Contains(t, logs.String(), "path="+tc.route)
			assert.NotContains(t, logs.String(), token)
		})
	}
}

// activatingUsers activates the fixture's pending account, which the mock user
// client alone does not.
type activatingUsers struct {
	*restMockUserClient
}

func (u activatingUsers) ActivatePending(ctx context.Context, userID uint64) (*qrdbtransport.User, error) {
	return u.UpdateUser(ctx, &qrdbtransport.UpdateUserRequest{ID: userID, Lifecycle: string(qrdbsdk.LifecycleActive)})
}

func (u activatingUsers) ActivateWithCertBinding(ctx context.Context, userID uint64, _ string, _ int64) (*qrdbtransport.User, error) {
	return u.ActivatePending(ctx, userID)
}

// followerInvites is an invitation store on a node that is not the leader: it
// reads, and refuses to mark an invitation redeemed.
type followerInvites struct {
	xkms.InviteStore
}

func (followerInvites) Redeem(context.Context, string, string) (*qrdbsdk.InviteEntity, error) {
	return nil, errNotLeaderTest()
}

// bundleCA is a CA of which only the bundle is read.
type bundleCA struct {
	provider.CA
	bundle []byte
}

func (c bundleCA) CABundle() ([]byte, error) { return c.bundle, nil }

// TestInviteActivation_UnredeemedInvitationAsksToSignIn checks both invitation
// routes on a node that activated the account and lost the leadership before it
// marked the invitation redeemed: the caller reads that it can sign in, and the
// cause goes to the log.
func TestInviteActivation_UnredeemedInvitationAsksToSignIn(t *testing.T) {
	for name, activate := range map[string]func(*testing.T, *xkms.XKMSService, http.Handler, string) *httptest.ResponseRecorder{
		"fido2": func(t *testing.T, _ *xkms.XKMSService, h http.Handler, path string) *httptest.ResponseRecorder {
			return finishPasskey(t, h, "example.com", path+"/fido2", "")
		},
		"piv": func(t *testing.T, svc *xkms.XKMSService, h http.Handler, path string) *httptest.ResponseRecorder {
			ca, caKey := generateTestECDSACACert(t)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "invitee"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}, ca, &key.PublicKey, caKey)
			require.NoError(t, err)
			certPEM := func(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }
			svc.SetCA(bundleCA{bundle: certPEM(ca.Raw)})
			body, err := json.Marshal(map[string]string{"cert_pem": string(certPEM(der))})
			require.NoError(t, err)
			return postToFollower(h, path+"/piv/activate", string(body))
		},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			f := setupInviteHandlerTest(t)
			svc, err := xkms.Get()
			require.NoError(t, err)
			svc.SetUserClients(activatingUsers{f.users}, &restMockRoleClient{})
			svc.SetInviteStore(followerInvites{f.inviteStore})
			s := &Server{logger: slog.New(slog.NewTextHandler(&logs, nil))}
			router := chi.NewRouter()
			router.Use(s.errorLogMiddleware())
			router.Mount("/", f.router)

			rec := activate(t, svc, router, "/invites/system/"+f.token(t))
			assert.Equal(t, http.StatusConflict, rec.Code)
			assertNoLeaderNamed(t, rec)
			var answer ErrorResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &answer))
			assert.Contains(t, []string{answer.Error, answer.Message}, xkms.ErrInviteActivated.Error())
			assert.NotContains(t, rec.Body.String(), "leader")
			assert.Contains(t, logs.String(), errNotLeaderTest().Error())

			u, err := f.users.GetUser(context.Background(), f.userID)
			require.NoError(t, err)
			assert.Equal(t, string(qrdbsdk.LifecycleActive), u.Lifecycle)
		})
	}
}

// TestImportToken_UsedUpTokenNamesNoLeader checks key import and unwrap on a
// follower: a request with an import token, which only this node holds, names
// no leader, and one without a token still does.
func TestImportToken_UsedUpTokenNamesNoLeader(t *testing.T) {
	ks := setupImportExportTestService(t, "test-backend")
	var refusal error
	ks.backend.ImportKeyFunc = func(*types.KeyAttributes, *backend.WrappedKeyMaterial) error {
		return refusal
	}
	ks.backend.UnwrapKeyFunc = func(*backend.WrappedKeyMaterial, *backend.ImportParameters) ([]byte, error) {
		return nil, refusal
	}
	ctx := newTestHandlerContext()
	wrappingKey, err := json.Marshal(getWrappingPublicKeyPEM(t, ks.backend.wrappingKey))
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		fields  string
	}{
		"import": {ctx.ImportKeyHandler, `"key_id": "k", "key_type": "rsa"`},
		"unwrap": {ctx.UnwrapKeyHandler, `"wrapping_public_key_pem": ` + string(wrappingKey)},
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"backend": "test-backend", "wrapped_key": "dGVzdA==", "algorithm": "RSAES_OAEP_SHA_256", ` + tc.fields
			refusal = &importtoken.SpentError{Err: errNotLeaderTest()}
			assertStartAgain(t, postToFollower(tc.handler, "/", body+`, "import_token": "dG9rZW4="}`))

			// The token of a PKCS#11 import names a wrapping key that outlives
			// the failure, so the leader can serve the same request while the
			// failed import left no key behind.
			refusal = errNotLeaderTest()
			for _, token := range []string{`, "import_token": "dG9rZW4="}`, "}"} {
				rec := postToFollower(tc.handler, "/", body+token)
				assert.Equal(t, http.StatusMisdirectedRequest, rec.Code, rec.Body.String())
				assert.Equal(t, "10.0.0.2:8443", rec.Header().Get(leaderAPIHeader))
			}
		})
	}
}

// TestRequestLog_CarriesNoInviteToken checks every log entry of the full router
// for each invitation route: the start and the end of a request name the path
// with the token replaced, and no entry contains the token.
func TestRequestLog_CarriesNoInviteToken(t *testing.T) {
	for name, tc := range map[string]struct{ method, step string }{
		"read":         {http.MethodGet, ""},
		"begin fido2":  {http.MethodPost, "/fido2/begin"},
		"finish fido2": {http.MethodPost, "/fido2/finish"},
		"activate piv": {http.MethodPost, "/piv/activate"},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupInviteHandlerTest(t)
			svc, err := xkms.Get()
			require.NoError(t, err)
			var logs bytes.Buffer
			server, err := NewServer(&Config{
				Authenticator: auth.NewNoOpAuthenticator(),
				Backends:      map[string]xkms.Backend{"mem": xkmsmocks.NewMockKeyStore()},
				XKMSService:   svc,
				Logger:        slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			})
			require.NoError(t, err)
			token := f.token(t)

			rec := httptest.NewRecorder()
			server.server.Handler.ServeHTTP(rec, httptest.NewRequest(tc.method, "/api/v1/invites/system/"+token+tc.step, strings.NewReader("{}")))
			require.NotEqual(t, http.StatusNotFound, rec.Code, rec.Body.String())
			assert.Equal(t, 2, strings.Count(logs.String(), "path=/api/v1/invites/system/{token}"+tc.step+" "), logs.String())
			assert.Contains(t, logs.String(), "Request started")
			assert.Contains(t, logs.String(), "Request completed")
			assert.NotContains(t, logs.String(), token)
		})
	}
}
