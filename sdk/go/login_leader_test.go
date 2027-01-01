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

package xkms

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newLoginFollower serves a node that refuses every request with a 421 naming
// leaderAddr, adds its certificate to pool and counts the requests.
func newLoginFollower(t *testing.T, pool *x509.CertPool, leaderAddr string) (string, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if leaderAddr != "" {
			w.Header().Set("X-XKMS-Leader-API-Address", leaderAddr)
		}
		w.WriteHeader(http.StatusMisdirectedRequest)
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool.AddCert(srv.Certificate())
	return srv.URL, calls
}

// TestLoginClient_FollowerNamesTheLeader proves each session request a follower
// refuses completes at the leader it names, with the caller's own certificate,
// token and body.
func TestLoginClient_FollowerNamesTheLeader(t *testing.T) {
	leader, pool := newLoginTestServer(t)
	follower, calls := newLoginFollower(t, pool, leader.Listener.Addr().String())
	cert := newTestClientCertificate(t)
	c, err := NewLoginClient(LoginClientConfig{BaseURL: follower, ClientCertificate: &cert, RootCAs: pool})
	require.NoError(t, err)
	ctx := context.Background()

	pair, err := c.PIVLogin(ctx)
	require.NoError(t, err)
	assert.Equal(t, "at", pair.AccessToken)

	pair, err = c.Refresh(ctx, "rt")
	require.NoError(t, err)
	assert.Equal(t, "at2", pair.AccessToken)

	require.NoError(t, c.Logout(ctx, "at", "rt"))
	assert.EqualValues(t, 3, calls.Load(), "one request each at the follower")
}

// TestLoginClient_FollowerRefusalNotFollowed proves which 421 answers reach the
// caller: a second one, one without a leader, and one with an address that is
// not a bare host:port.
func TestLoginClient_FollowerRefusalNotFollowed(t *testing.T) {
	pool := x509.NewCertPool()
	last, lastCalls := newLoginFollower(t, pool, "127.0.0.1:1")
	for _, tt := range []struct {
		name, leader, reason string
		lastCalls            int32
	}{
		{"second refusal", last[len("https://"):], "", 1},
		{"no leader named", "", "", 0},
		{"address is a URL", last, "malformed leader API address", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			lastCalls.Store(0)
			follower, calls := newLoginFollower(t, pool, tt.leader)
			c, err := NewLoginClient(LoginClientConfig{BaseURL: follower, RootCAs: pool})
			require.NoError(t, err)

			_, err = c.Refresh(context.Background(), "rt")
			var refused *LoginClientError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, http.StatusMisdirectedRequest, refused.Status)
			assert.Contains(t, refused.Reason, tt.reason)
			assert.EqualValues(t, 1, calls.Load())
			assert.Equal(t, tt.lastCalls, lastCalls.Load())
		})
	}
}

// TestLoginClient_LeaderNamedByAnotherOriginNotFollowed proves a server an HTTP
// redirect leads to cannot name where the refresh token goes next.
func TestLoginClient_LeaderNamedByAnotherOriginNotFollowed(t *testing.T) {
	pool := x509.NewCertPool()
	last, lastCalls := newLoginFollower(t, pool, "")
	elsewhere, elsewhereCalls := newLoginFollower(t, pool, last[len("https://"):])
	configured := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	configured.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	configured.StartTLS()
	t.Cleanup(configured.Close)
	pool.AddCert(configured.Certificate())
	c, err := NewLoginClient(LoginClientConfig{BaseURL: configured.URL, RootCAs: pool})
	require.NoError(t, err)

	_, err = c.Refresh(context.Background(), "rt")
	var refused *LoginClientError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusMisdirectedRequest, refused.Status)
	assert.EqualValues(t, 1, elsewhereCalls.Load())
	assert.Zero(t, lastCalls.Load())
}
