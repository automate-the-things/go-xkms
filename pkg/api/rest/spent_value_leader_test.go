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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/go-chi/chi/v5"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	pkgwebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// followerCredentials is a passkey store on a node that is not the leader: it
// reads, and refuses to save a new passkey.
type followerCredentials struct {
	pkgwebauthn.CredentialStore
}

func (followerCredentials) Save(context.Context, *pkgwebauthn.Credential) error {
	return errNotLeaderTest()
}

// newFollowerWebAuthn builds a relying party for rpID on stores whose passkey
// store refuses every new passkey.
func newFollowerWebAuthn(t *testing.T, rpID string, stores *webauthntest.Stores) *pkgwebauthn.Service {
	t.Helper()
	allowRegistration := true
	wa, err := pkgwebauthn.NewService(pkgwebauthn.ServiceParams{
		Config: &pkgwebauthn.Config{
			RPID: rpID, RPDisplayName: "xkms test", RPOrigins: []string{"https://" + rpID},
			AllowPublicRegistration: &allowRegistration,
		},
		UserStore:       stores.Users,
		SessionStore:    pkgwebauthn.NewMemorySessionStore(),
		CredentialStore: followerCredentials{CredentialStore: stores.Credentials},
	})
	require.NoError(t, err)
	return wa
}

// postToFollower sends body to h through a writer that can name the leader.
func postToFollower(h http.Handler, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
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
	rec := postToFollower(h, path+"/begin", beginBody)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var ceremony struct {
		SessionID   string `json:"session_id"`
		OptionsJSON string `json:"options_json"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &ceremony))

	var creation protocol.CredentialCreation
	require.NoError(t, json.Unmarshal([]byte(ceremony.OptionsJSON), &creation))
	options, err := json.Marshal(creation.Response)
	require.NoError(t, err)
	parsed, err := virtualwebauthn.ParseAttestationOptions(string(options))
	require.NoError(t, err)

	rp := virtualwebauthn.RelyingParty{Name: "xkms test", ID: rpID, Origin: "https://" + rpID}
	body, err := json.Marshal(map[string]string{
		"session_id": ceremony.SessionID,
		"attestation_json": virtualwebauthn.CreateAttestationResponse(rp, virtualwebauthn.NewAuthenticator(),
			virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeRSA), *parsed),
	})
	require.NoError(t, err)
	return postToFollower(h, path+"/finish", string(body))
}

// TestPasskeyRegistration_UsedUpCeremonyNamesNoLeader checks both registration
// routes on a follower: the ceremony lives in this node's memory and is used
// up before the passkey is saved, so the leader could not finish it.
func TestPasskeyRegistration_UsedUpCeremonyNamesNoLeader(t *testing.T) {
	t.Run("invitation", func(t *testing.T) {
		f := setupInviteHandlerTest(t)
		svc, err := xkms.Get()
		require.NoError(t, err)
		svc.SetWebAuthn(newFollowerWebAuthn(t, "example.com", webauthntest.NewStoresFor(t, f.users)))

		assertStartAgain(t, finishPasskey(t, f.router, "example.com", "/invites/system/"+f.token(t)+"/fido2", ""))
	})

	t.Run("sdk", func(t *testing.T) {
		router := setupFIDO2HandlerTest(t, newFollowerWebAuthn(t, "localhost", webauthntest.NewStores(t)))

		assertStartAgain(t, finishPasskey(t, router, "localhost", "/webauthn/sdk/registration",
			`{"email":"alice@example.com","display_name":"Alice"}`))
	})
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
			// the failure, so the leader can serve the same request.
			refusal = errNotLeaderTest()
			for _, token := range []string{`, "import_token": "dG9rZW4="}`, "}"} {
				rec := postToFollower(tc.handler, "/", body+token)
				assert.Equal(t, http.StatusMisdirectedRequest, rec.Code, rec.Body.String())
				assert.Equal(t, "10.0.0.2:8443", rec.Header().Get(leaderAPIHeader))
			}
		})
	}
}
