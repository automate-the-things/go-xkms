package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

func TestBuildOIDCCredentials_AlreadyBuiltIsKept(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	built := &credential.Service{}
	s.oidcCredentials = built

	s.buildOIDCCredentials()
	assert.Same(t, built, s.OIDCCredentialService())
}

func TestBuildOIDCCredentials_WithoutNodeStaysOff(t *testing.T) {
	var logs bytes.Buffer
	s := newMinimalServer(t, &config.Config{})
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))

	s.buildOIDCCredentials()
	assert.Nil(t, s.OIDCCredentialService())
	assert.Contains(t, logs.String(), "barrier registry and qrdb node")
}

// TestBuildOIDCCredentials_NoCoordinationStaysOff gives the server a client
// whose transport serves no coordination plane: the feature stays off and
// the reason is logged.
func TestBuildOIDCCredentials_NoCoordinationStaysOff(t *testing.T) {
	client, _, err := testutil.NewQRDBFakeClient()
	require.NoError(t, err)
	var logs bytes.Buffer
	s := newMinimalServer(t, &config.Config{})
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.barrierRegistry = &seal.BarrierRegistry{}
	s.qrdbClient = client

	s.buildOIDCCredentials()
	assert.Nil(t, s.OIDCCredentialService())
	assert.Contains(t, logs.String(), "level=WARN")
	assert.Contains(t, logs.String(), "xkms feature off")
}

// TestBuildOIDCCredentials_BuiltOverTheEmbeddedNode proves New builds the
// credential service once the embedded node runs, and that the service's
// scheduler, over the node's own leases and barrier, refreshes a
// stored login close to its expiry with no consumer asking for its token.
func TestBuildOIDCCredentials_BuiltOverTheEmbeddedNode(t *testing.T) {
	var refreshes atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshes.Add(1)
		assert.Equal(t, "refresh_token", r.FormValue("grant_type"))
		assert.Equal(t, "rt-0", r.FormValue("refresh_token"))
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at-1", "refresh_token": "rt-1", "token_type": "Bearer", "expires_in": 3600,
		}))
	}))
	t.Cleanup(idp.Close)

	node := newTenantLoginNode(t)
	svc := node.server.OIDCCredentialService()
	require.NotNil(t, svc, "New builds the service after the embedded node starts")

	// The scheduler looks for due credentials when it starts and then every
	// credential.DefaultSchedulerInterval. Storing the login while no scheduler
	// runs and building the service again, as a restarted server does, spares
	// the test that wait.
	node.server.closeOIDCCredentials()
	require.Nil(t, node.server.OIDCCredentialService())
	ctx := context.Background()
	coord, err := node.server.qrdbClient.Coordination()
	require.NoError(t, err)
	leaseCtx, err := node.server.qrdbNode.ServiceContext(ctx)
	require.NoError(t, err)
	// A scheduler stopped while it was taking its lease leaves the lease to
	// expire.
	require.Eventually(t, func() bool {
		lease, err := coord.AcquireLease(leaseCtx, "xkms/oidc/scheduler", credential.DefaultSchedulerInterval)
		return err == nil && lease.Release(leaseCtx) == nil
	}, 4*credential.DefaultSchedulerInterval, 10*time.Millisecond, "the stopped scheduler's lease is free")

	// The system tenant's credentials are sealed on the node's own barrier; the
	// fixture's other tenants are prefix-isolated and have none.
	operator := scope.Principal{TenantID: scope.SystemTenant, Subject: "operator", Authenticated: true}
	ref := credential.Ref{Scope: scope.Tenant, Name: "codex"}
	_, err = svc.Create(ctx, operator, ref,
		credential.Config{Issuer: idp.URL, ClientID: "client-1", TokenEndpoint: idp.URL + "/token"},
		&credential.Tokens{AccessToken: "at-0", RefreshToken: "rt-0", ExpiresAt: time.Now().Add(time.Minute)})
	require.NoError(t, err)

	node.server.buildOIDCCredentials()
	svc = node.server.OIDCCredentialService()
	require.NotNil(t, svc)

	// Get reads the record and never refreshes it, so only the scheduler can
	// move the expiry.
	require.Eventually(t, func() bool {
		c, err := svc.Get(ctx, operator, ref)
		return err == nil && c.ExpiresAt.After(time.Now().Add(30*time.Minute))
	}, 2*credential.DefaultSchedulerInterval, 10*time.Millisecond, "the scheduler refreshes the credential")
	token, err := svc.GetAccessToken(ctx, operator, ref)
	require.NoError(t, err)
	assert.Equal(t, "at-1", token.AccessToken)
	assert.Equal(t, int32(1), refreshes.Load(), "a fresh token is not refreshed again")
}
