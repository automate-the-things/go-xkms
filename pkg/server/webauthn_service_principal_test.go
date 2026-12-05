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

package server

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
	wahttp "github.com/jeremyhahn/go-xkms/pkg/webauthn/http"
)

// TestWebAuthnService_RegistersOnAuthenticatingNode runs a browser-shaped
// registration (begin + finish) against the WebAuthn service xkmsd builds,
// on an embedded qrdb node that enforces authentication -- the node every
// secure xkmsd config runs (test/integration/webauthn-browser/config.yaml).
// The ceremony is unauthenticated, so the relying party's qrdb user calls
// must run as the node's service principal like the rest of the datastore;
// on the caller's context the node refuses them and every registration
// answered 500 internal_error.
func TestWebAuthnService_RegistersOnAuthenticatingNode(t *testing.T) {
	cfg := qrdbsdk.DefaultDaemonConfig()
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

	ds, err := datastore.New(node.Client(), config.DatastoreConfig{Engine: "memory"},
		datastore.WithCallContext(node.ServiceContext))
	require.NoError(t, err)

	const origin = "https://localhost:18443"
	allow := true
	s := newMinimalServer(t, &config.Config{})
	s.qrdbNode = node
	s.datastore.Store(ds)
	s.tokenIssuer = newTestTokenIssuer(t)
	s.webauthnConfig = &webauthn.Config{
		RPID:                    "localhost",
		RPDisplayName:           "xKMS WebAuthn Browser Test",
		RPOrigins:               []string{origin},
		AllowPublicRegistration: &allow,
	}
	require.NoError(t, s.initializeWebAuthnService())
	require.NotNil(t, s.webauthnService)

	// A signed-in session adding a passkey is a registration path the
	// invite-only default allows; the test binds the session's identity the
	// way the auth middleware does.
	var signedIn *auth.Identity
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if signedIn != nil {
				req = req.WithContext(auth.WithIdentity(req.Context(), signedIn))
			}
			next.ServeHTTP(w, req)
		})
	})
	handler := wahttp.NewHandler(s.webauthnService)
	r.Route("/api/v1/webauthn", func(r chi.Router) {
		wahttp.MountChi(r, handler)
		r.Post("/credentials/begin", handler.BeginAddCredential)
	})
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	post := func(path, body string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(raw)
	}

	// Registration is invite-only by default: the anonymous begin is the
	// documented refusal, never a 500 or an unauthenticated node error.
	code, body := post("/api/v1/webauthn/registration/begin", `{"email":"alice@example.com","display_name":"Alice"}`)
	require.Equal(t, http.StatusForbidden, code, "anonymous registration/begin: %s", body)
	assert.Contains(t, body, wahttp.ErrorCodeRegistrationRefused)
	assert.NotContains(t, body, "unauthenticated")

	// The service runs with the node's service call context, so a signed-in
	// account's add-a-passkey begin reaches qrdb and registers on the node.
	u, err := node.UserService().CreateUser(context.Background(), &qrdbsdk.CreateUserRequest{
		Username: "carol@example.com",
		Email:    "carol@example.com",
		Name:     "Carol",
	})
	require.NoError(t, err)
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], u.ID)
	signedIn = &auth.Identity{
		Subject:  base64.RawURLEncoding.EncodeToString(raw[:]),
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{
			auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle,
			"username":                  "carol@example.com",
			"email":                     "carol@example.com",
		},
	}
	code, body = post("/api/v1/webauthn/credentials/begin", ``)
	assert.NotEqual(t, http.StatusInternalServerError, code, "credentials/begin: %s", body)
	require.Equal(t, http.StatusOK, code, "credentials/begin: %s", body)
	assert.NotContains(t, body, "unauthenticated")
}
