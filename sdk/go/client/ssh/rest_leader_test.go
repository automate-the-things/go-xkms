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

package ssh_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// newSSHFollower serves a node that refuses every request with a 421 naming
// leaderAddr and counts the requests.
func newSSHFollower(t *testing.T, leaderAddr string) (string, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		if leaderAddr != "" {
			w.Header().Set("X-XKMS-Leader-API-Address", leaderAddr)
		}
		w.WriteHeader(http.StatusMisdirectedRequest)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, calls
}

func newSSHClient(t *testing.T, baseURL string) sdkssh.Client {
	t.Helper()
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: baseURL, AuthToken: "caller"})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })
	return client
}

// TestREST_FollowerNamesTheLeader proves a write a follower refuses completes
// at the leader it names, with the caller's token, path and body.
func TestREST_FollowerNamesTheLeader(t *testing.T) {
	var got atomic.Pointer[http.Request]
	var gotBody atomic.Value
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		gotBody.Store(string(body))
		got.Store(r)
		_, err = w.Write([]byte(`{"name":"deploy"}`))
		assert.NoError(t, err)
	}))
	t.Cleanup(leader.Close)
	follower, calls := newSSHFollower(t, strings.TrimPrefix(leader.URL, "http://"))

	key, err := newSSHClient(t, follower).Keys().Generate(context.Background(),
		sdkssh.GenerateRequest{Scope: "user", Owner: "alice", Name: "deploy"})
	require.NoError(t, err)
	assert.Equal(t, "deploy", key.Name)
	assert.EqualValues(t, 1, calls.Load(), "one request at the follower")

	r := got.Load()
	assert.Equal(t, http.MethodPost, r.Method)
	assert.Equal(t, "/xkms/v1/ssh/keys", r.URL.Path)
	assert.Equal(t, "Bearer caller", r.Header.Get("Authorization"))
	assert.Contains(t, gotBody.Load(), `"alice"`)
}

// TestREST_FollowerRefusalNotFollowed proves which 421 answers reach the
// caller: a second one, one without a leader, and one with an address that is
// not a bare host:port.
func TestREST_FollowerRefusalNotFollowed(t *testing.T) {
	last, lastCalls := newSSHFollower(t, "127.0.0.1:1")
	remove := func(t *testing.T, leaderAddr string) error {
		follower, calls := newSSHFollower(t, leaderAddr)
		lastCalls.Store(0)
		err := newSSHClient(t, follower).Keys().Delete(context.Background(),
			sdkssh.DeleteKeyRequest{Scope: "user", Owner: "alice", Name: "deploy"})
		assert.EqualValues(t, 1, calls.Load())
		return err
	}

	t.Run("second refusal", func(t *testing.T) {
		var refused *sdkssh.ServerError
		require.ErrorAs(t, remove(t, strings.TrimPrefix(last, "http://")), &refused)
		assert.Equal(t, http.StatusMisdirectedRequest, refused.StatusCode)
		assert.EqualValues(t, 1, lastCalls.Load())
	})
	t.Run("no leader named", func(t *testing.T) {
		var refused *sdkssh.ServerError
		require.ErrorAs(t, remove(t, ""), &refused)
		assert.Equal(t, http.StatusMisdirectedRequest, refused.StatusCode)
	})
	t.Run("address is a URL", func(t *testing.T) {
		var malformed *sdkssh.ProtocolError
		require.ErrorAs(t, remove(t, last), &malformed)
		assert.Contains(t, malformed.Message, "malformed leader API address")
		assert.Zero(t, lastCalls.Load())
	})
}

// TestREST_LeaderNamedByAnotherOriginNotFollowed proves a server an HTTP
// redirect leads to cannot name where the caller's token and body go next.
func TestREST_LeaderNamedByAnotherOriginNotFollowed(t *testing.T) {
	last, lastCalls := newSSHFollower(t, "")
	elsewhere, elsewhereCalls := newSSHFollower(t, strings.TrimPrefix(last, "http://"))
	configured := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(configured.Close)

	_, err := newSSHClient(t, configured.URL).Keys().Generate(context.Background(),
		sdkssh.GenerateRequest{Scope: "user", Owner: "alice", Name: "deploy"})
	var refused *sdkssh.ServerError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusMisdirectedRequest, refused.StatusCode)
	assert.EqualValues(t, 1, elsewhereCalls.Load())
	assert.Zero(t, lastCalls.Load())
}

// TestREST_RepeatKeepsTheRedirectPolicy proves the caller's own redirect policy
// also holds for the request repeated at the leader.
func TestREST_RepeatKeepsTheRedirectPolicy(t *testing.T) {
	last, lastCalls := newSSHFollower(t, "")
	leader := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, last+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(leader.Close)
	follower, _ := newSSHFollower(t, strings.TrimPrefix(leader.URL, "http://"))
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: follower, AuthToken: "caller", HTTPClient: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, client.Close()) })

	_, err = client.Keys().Generate(context.Background(),
		sdkssh.GenerateRequest{Scope: "user", Owner: "alice", Name: "deploy"})
	var refused *sdkssh.ServerError
	require.ErrorAs(t, err, &refused)
	assert.Equal(t, http.StatusTemporaryRedirect, refused.StatusCode)
	assert.Zero(t, lastCalls.Load())
}
