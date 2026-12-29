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
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/auth/token"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

const leaderAPIHeader = "X-XKMS-Leader-API-Address"

// errNotLeaderTest is go-qrdb's refusal of a write on a follower.
func errNotLeaderTest() error {
	return &qrdbtransport.NotLeaderError{ShardID: 1, LeaderID: 2, LeaderAddress: "10.0.0.2:63001"}
}

// scriptedLeader answers every leader lookup with a fixed endpoint or error
// and keeps the protocol it was last asked for. It serves as the service's
// cluster client and as the REST surface's resolver.
type scriptedLeader struct {
	addr     string
	err      error
	protocol atomic.Value
}

func (l *scriptedLeader) LeaderEndpoint(_ context.Context, _ uint64, protocol string) (string, error) {
	l.protocol.Store(protocol)
	return l.addr, l.err
}

func (l *scriptedLeader) ClusterLeaderEndpoint(ctx context.Context, protocol string) (string, error) {
	return l.LeaderEndpoint(ctx, 1, protocol)
}

// newFollowerServer builds a REST server over a real XKMSService whose backend
// refuses to generate a key the way a Raft follower does.
func newFollowerServer(t *testing.T, cluster xkms.ClusterClient) *Server {
	t.Helper()
	backend := xkmsmocks.NewMockKeyStore()
	backend.GenerateECDSAFunc = func(*types.KeyAttributes) (stdcrypto.PrivateKey, error) {
		return nil, errNotLeaderTest()
	}
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"mem": backend},
		DefaultBackend: "mem",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetClusterClient(cluster, 1)

	server, err := NewServer(&Config{
		Authenticator: auth.NewNoOpAuthenticator(),
		Backends:      map[string]xkms.Backend{"mem": backend},
		XKMSService:   svc,
		Logger:        testLogger(),
	})
	require.NoError(t, err)
	return server
}

func generateKeyRequest() *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/keys",
		bytes.NewReader([]byte(`{"key_id":"web","backend":"mem","key_type":"signing","algorithm":"ecdsa","curve":"P-256"}`)))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// TestGenerateKey_FollowerNamesTheLeader proves a write refused by a follower
// is answered with 421 and the leader's API address, for REST and for QUIC
// (HTTP/3 on the same handlers), and that a leader the node cannot name costs
// the address and never the 421.
func TestGenerateKey_FollowerNamesTheLeader(t *testing.T) {
	cases := []struct {
		name         string
		protoMajor   int
		leader       *scriptedLeader
		wantProtocol string
		wantAddr     string
	}{
		{"rest", 1, &scriptedLeader{addr: "10.0.0.2:8443"}, transport.APIProtocolREST, "10.0.0.2:8443"},
		{"http2", 2, &scriptedLeader{addr: "10.0.0.2:8443"}, transport.APIProtocolREST, "10.0.0.2:8443"},
		{"quic", 3, &scriptedLeader{addr: "10.0.0.2:8443"}, transport.APIProtocolQUIC, "10.0.0.2:8443"},
		{"lookup fails", 1, &scriptedLeader{err: &errs.Message{Msg: "no leader"}}, transport.APIProtocolREST, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newFollowerServer(t, tc.leader)
			req := generateKeyRequest()
			req.ProtoMajor = tc.protoMajor

			rec := doAuthRequest(t, server, req)

			require.Equal(t, http.StatusMisdirectedRequest, rec.Code, rec.Body.String())
			assert.Equal(t, tc.wantProtocol, tc.leader.protocol.Load())
			assert.Equal(t, tc.wantAddr, rec.Header().Get(leaderAPIHeader))
			if tc.wantAddr == "" {
				assert.NotContains(t, rec.Header(), http.CanonicalHeaderKey(leaderAPIHeader))
			}
			var body NotLeaderResponse
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
			assert.Equal(t, tc.wantAddr, body.LeaderAPIAddress)
			assert.Equal(t, uint64(2), body.LeaderID)
		})
	}
}

// TestGenerateKey_ClientCompletesTheWriteOnTheLeader proves the Go client,
// pointed at a follower, creates the key on the leader the follower names.
func TestGenerateKey_ClientCompletesTheWriteOnTheLeader(t *testing.T) {
	var created atomic.Value
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/keys" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		created.Store(string(body))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"key_id":"web"}`))
	}))
	defer leader.Close()

	server := newFollowerServer(t, &scriptedLeader{addr: leader.Listener.Addr().String()})
	follower := httptest.NewServer(server.server.Handler)
	defer follower.Close()

	cfg := transport.DefaultConfig()
	cfg.Address = follower.URL
	client, err := resttransport.NewWithConfig(cfg)
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	require.NoError(t, client.Connect(context.Background()))

	_, err = client.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		KeyID: "web", Backend: "mem", KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	got, ok := created.Load().(string)
	require.True(t, ok, "the leader received the write")
	assert.Contains(t, got, `"web"`)
}

// notLeaderPKCS11 is a pkcs11StateServicer no method of which is called: the
// responder under test is handed its error directly.
type notLeaderPKCS11 struct{ pkcs11StateServicer }

// notLeaderPasswords refuses the status read that follows an unlock.
type notLeaderPasswords struct{ PasswordServicer }

func (notLeaderPasswords) PasswordStoreStatus(context.Context) (*transport.PasswordStoreStatusResponse, error) {
	return nil, errNotLeaderTest()
}

// TestErrorWriters_NotLeaderNamesTheLeader proves every REST error writer
// answers a follower's refusal the same way, also wrapped: the writers that
// classify the error or hide its text answer 421 before they do so.
func TestErrorWriters_NotLeaderNamesTheLeader(t *testing.T) {
	writers := map[string]func(http.ResponseWriter, *http.Request, error){
		"writeError": func(w http.ResponseWriter, _ *http.Request, err error) {
			writeError(w, err, http.StatusInternalServerError)
		},
		"mapKeyOpError": func(w http.ResponseWriter, _ *http.Request, err error) { mapKeyOpError(w, err) },
		"tenant":        func(w http.ResponseWriter, _ *http.Request, err error) { handleTenantError(w, err) },
		"ssh":           func(w http.ResponseWriter, _ *http.Request, err error) { writeSSHError(w, err) },
		"devices":       func(w http.ResponseWriter, _ *http.Request, err error) { writeDeviceError(w, err) },
		"password": func(w http.ResponseWriter, _ *http.Request, err error) {
			passwordWriteServiceError(w, err, "failed")
		},
		"password status": func(w http.ResponseWriter, r *http.Request, _ error) {
			NewPasswordHandlers(notLeaderPasswords{}).writeStatus(w, r, "ok", "failed")
		},
		"platform store": func(w http.ResponseWriter, _ *http.Request, err error) {
			platformStoreWriteServiceError(w, err, "failed")
		},
		"pkcs11 state": func(w http.ResponseWriter, _ *http.Request, err error) {
			(&PKCS11StateHandlers{servicer: notLeaderPKCS11{}}).respond(w, nil, err)
		},
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			w := &errorLogWriter{ResponseWriter: rec, request: req, leader: &scriptedLeader{addr: "10.0.0.2:8443"}}

			write(w, req, &errs.Wrapped{Msg: "store", Err: errNotLeaderTest()})

			assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
			assert.Equal(t, "10.0.0.2:8443", rec.Header().Get(leaderAPIHeader))
		})
	}
}

// TestRedirectNotLeader_OtherErrorWritesNothing proves an error that is not a
// follower's refusal is left to the caller's own error path.
func TestRedirectNotLeader_OtherErrorWritesNothing(t *testing.T) {
	leader := &scriptedLeader{addr: "10.0.0.2:8443"}
	rec := httptest.NewRecorder()
	w := &errorLogWriter{ResponseWriter: rec, request: httptest.NewRequest(http.MethodPost, "/", nil), leader: leader}

	assert.False(t, redirectNotLeader(w, &errs.Message{Msg: "disk full"}))
	assert.Empty(t, rec.Header())
	assert.Zero(t, rec.Body.Len())
	assert.Nil(t, leader.protocol.Load(), "no lookup for another error")
}

// TestRedirectNotLeader_FailedLookupIsLogged proves the lookup's error is not
// lost: the client sees the 421, the operator sees why it names no address.
func TestRedirectNotLeader_FailedLookupIsLogged(t *testing.T) {
	var logs bytes.Buffer
	rec := httptest.NewRecorder()
	w := &errorLogWriter{
		ResponseWriter: rec,
		logger:         slog.New(slog.NewTextHandler(&logs, nil)),
		request:        httptest.NewRequest(http.MethodPost, "/", nil),
		leader:         &scriptedLeader{err: &errs.Message{Msg: "registry unreadable"}},
	}

	require.True(t, redirectNotLeader(w, errNotLeaderTest()))
	assert.Equal(t, http.StatusMisdirectedRequest, rec.Code)
	assert.Contains(t, logs.String(), "registry unreadable")
	assert.NotContains(t, rec.Body.String(), "registry unreadable")
}

// followerRefreshStore refuses every operation as a Raft follower once
// follower is set, and Save alone once saveRefused is.
type followerRefreshStore struct {
	*token.MemoryRefreshStore
	follower    atomic.Bool
	saveRefused atomic.Bool
}

func (s *followerRefreshStore) Save(ctx context.Context, rec *token.Record) error {
	if s.follower.Load() || s.saveRefused.Load() {
		return errNotLeaderTest()
	}
	return s.MemoryRefreshStore.Save(ctx, rec)
}

func (s *followerRefreshStore) MarkRotated(ctx context.Context, family, jti string) error {
	if s.follower.Load() {
		return errNotLeaderTest()
	}
	return s.MemoryRefreshStore.MarkRotated(ctx, family, jti)
}

func (s *followerRefreshStore) RevokeFamily(ctx context.Context, family string) error {
	if s.follower.Load() {
		return errNotLeaderTest()
	}
	return s.MemoryRefreshStore.RevokeFamily(ctx, family)
}

// newFollowerIssuer builds a token issuer over a followerRefreshStore and mints
// one session on it.
func newFollowerIssuer(t *testing.T, key *ecdsa.PrivateKey) (*token.Issuer, *followerRefreshStore, *token.Pair) {
	t.Helper()
	store := &followerRefreshStore{MemoryRefreshStore: token.NewMemoryRefreshStore()}
	issuer, err := token.NewIssuer(&token.Config{
		Signer: key,
		KeyAttributes: &types.KeyAttributes{
			KeyAlgorithm:       x509.ECDSA,
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			Hash:               stdcrypto.SHA256,
		},
		RefreshStore: store,
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{Subject: "alice", TenantID: "tenant-a"})
	require.NoError(t, err)
	return issuer, store, pair
}

// assertNoLeaderNamed proves a response gives a client nothing to repeat the
// request with.
func assertNoLeaderNamed(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	assert.NotEqual(t, http.StatusMisdirectedRequest, rec.Code)
	assert.NotContains(t, rec.Header(), http.CanonicalHeaderKey(leaderAPIHeader))
	assert.NotContains(t, rec.Body.String(), "10.0.0.2")
}

// TestAuthRefresh_UsedUpTokenIsNotSentToTheLeader proves a refresh that lost
// the leadership between rotating its token and saving the successor asks for a
// new sign-in: the leader would take the repeated token for a replay.
func TestAuthRefresh_UsedUpTokenIsNotSentToTheLeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer, store, pair := newFollowerIssuer(t, key)
	store.saveRefused.Store(true)
	server := newAuthTestServer(t, func(c *Config) { c.TokenIssuer = issuer })
	body, err := json.Marshal(map[string]string{"refresh_token": pair.RefreshToken})
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	server.handleAuthRefresh(&errorLogWriter{ResponseWriter: rec, request: req, leader: &scriptedLeader{addr: "10.0.0.2:8443"}}, req)

	assertNoLeaderNamed(t, rec)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Contains(t, rec.Body.String(), "sign in again")

	store.saveRefused.Store(false)
	_, err = issuer.Refresh(context.Background(), pair.RefreshToken)
	var reuse *token.RefreshReuseError
	require.ErrorAs(t, err, &reuse, "the token was used up by the failed refresh")
}

// TestRefuseSpent proves the answer to a request whose one-time input is gone:
// 409, the instruction to start again, no leader, and the cause in the log.
func TestRefuseSpent(t *testing.T) {
	var logs bytes.Buffer
	rec := httptest.NewRecorder()
	w := &errorLogWriter{
		ResponseWriter: rec,
		logger:         slog.New(slog.NewTextHandler(&logs, nil)),
		request:        httptest.NewRequest(http.MethodPost, "/", nil),
		leader:         &scriptedLeader{addr: "10.0.0.2:8443"},
	}

	require.False(t, refuseSpent(w, &errs.Message{Msg: "disk full"}))
	assert.Zero(t, rec.Body.Len())

	require.True(t, refuseSpent(w, &errs.Wrapped{Msg: "save user", Err: errNotLeaderTest()}))
	assertNoLeaderNamed(t, rec)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Contains(t, rec.Body.String(), "start again")
	assert.Contains(t, logs.String(), "save user")
}

// TestAuthSession_FollowerNamesTheLeader proves the session routes, which
// replace a store error with a fixed text, still send the client to the
// leader when a follower cannot rotate or revoke a refresh token.
func TestAuthSession_FollowerNamesTheLeader(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issuer, store, pair := newFollowerIssuer(t, key)
	store.follower.Store(true)

	server := newAuthTestServer(t, func(c *Config) { c.TokenIssuer = issuer })
	body, err := json.Marshal(map[string]string{"refresh_token": pair.RefreshToken})
	require.NoError(t, err)

	for name, handler := range map[string]http.HandlerFunc{
		"refresh": server.handleAuthRefresh,
		"logout":  server.handleAuthLogout,
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
			handler(&errorLogWriter{ResponseWriter: rec, request: req, leader: &scriptedLeader{addr: "10.0.0.2:8443"}}, req)
			assert.Equal(t, http.StatusMisdirectedRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "10.0.0.2:8443", rec.Header().Get(leaderAPIHeader))
		})
	}

	t.Run("piv login", func(t *testing.T) {
		cert := generateTestCertificate(t, key)
		server := newAuthTestServer(t, func(c *Config) {
			c.TokenIssuer = issuer
			c.PIVLogin = &PIVLoginOptions{Enabled: true, AllowUnattested: true}
			c.AuthUserStore = &fakeAuthUserStore{user: auth.MTLSUser{Username: "alice", Roles: []string{"admin"}, TenantID: "system", Enabled: true}}
		})
		rec := doAuthRequest(t, server, pivRequest(cert))
		assert.Equal(t, http.StatusMisdirectedRequest, rec.Code, rec.Body.String())
	})
}
