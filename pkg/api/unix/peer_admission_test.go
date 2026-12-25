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

package unix

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/peercred"
)

// peerIdentityFor returns the identity a listener builds for a peer with uid
// and gid.
func peerIdentityFor(uid, gid uint32) *auth.Identity {
	return peerCredentialAuthInfo{credentials: &peercred.Credentials{UID: uid, GID: gid}}.identity()
}

// TestPeerCredentialPolicy_Authorize verifies the policy, as a
// qrdbsdk.Authorizer, admits a peer identity Allowed admits, refuses one it
// does not with *PeerCredentialDeniedError, and decides nothing but peer
// admission of a Unix peer identity.
func TestPeerCredentialPolicy_Authorize(t *testing.T) {
	policy := NewExclusivePeerCredentialPolicy([]uint32{4242}, []uint32{4343})
	ctx := context.Background()

	t.Run("allowlisted uid admitted", func(t *testing.T) {
		assert.NoError(t, policy.Authorize(ctx, peerIdentityFor(4242, 1), PeerAdmissionResource, PeerAdmissionAction))
	})
	t.Run("allowlisted gid admitted", func(t *testing.T) {
		assert.NoError(t, policy.Authorize(ctx, peerIdentityFor(65534, 4343), PeerAdmissionResource, PeerAdmissionAction))
	})
	t.Run("other peer refused", func(t *testing.T) {
		err := policy.Authorize(ctx, peerIdentityFor(65534, 65534), PeerAdmissionResource, PeerAdmissionAction)
		var denied *PeerCredentialDeniedError
		require.ErrorAs(t, err, &denied)
		assert.Equal(t, uint32(65534), denied.UID)
		assert.Equal(t, uint32(65534), denied.GID)
	})
	t.Run("other resource or action refused", func(t *testing.T) {
		assert.Error(t, policy.Authorize(ctx, peerIdentityFor(4242, 1), "keys", PeerAdmissionAction))
		assert.Error(t, policy.Authorize(ctx, peerIdentityFor(4242, 1), PeerAdmissionResource, "read"))
	})
	t.Run("non-peer identity refused", func(t *testing.T) {
		assert.Error(t, policy.Authorize(ctx, nil, PeerAdmissionResource, PeerAdmissionAction))
		forged := &auth.Identity{Subject: "uid:4242", Metadata: map[string]string{"uid": "4242", "gid": "1"}}
		assert.Error(t, policy.Authorize(ctx, forged, PeerAdmissionResource, PeerAdmissionAction))
		bad := peerIdentityFor(4242, 1)
		bad.Metadata["uid"] = "not-a-uid"
		assert.Error(t, policy.Authorize(ctx, bad, PeerAdmissionResource, PeerAdmissionAction))
	})
}

// admissionRecorder is a qrdbsdk.Authorizer recording the one admission
// request it is asked and answering it with err.
type admissionRecorder struct {
	identity         *auth.Identity
	resource, action string
	err              error
}

func (r *admissionRecorder) Authorize(_ context.Context, identity *auth.Identity, resource, action string) error {
	r.identity, r.resource, r.action = identity, resource, action
	return r.err
}

// acceptedUnixConn returns the server side of a fresh Unix-socket connection
// from this process.
func acceptedUnixConn(t *testing.T) *net.UnixConn {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(privateSocketDir(t), "admit.sock"), Net: "unix"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	client, err := net.Dial("unix", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := ln.AcceptUnix()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	return server
}

// TestPeerCredentialTransport_AdmissionAsksAuthorizer verifies the listener's
// handshake asks its admission qrdbsdk.Authorizer for peer admission with the
// peer's identity, and refuses the connection with the Authorizer's error.
func TestPeerCredentialTransport_AdmissionAsksAuthorizer(t *testing.T) {
	refusal := errors.New("refused by authorizer")
	recorder := &admissionRecorder{err: refusal}
	transport := &peerCredentialTransport{admission: recorder}

	conn, info, err := transport.ServerHandshake(acceptedUnixConn(t))
	require.ErrorIs(t, err, refusal)
	assert.Nil(t, conn)
	assert.Nil(t, info)
	assert.Equal(t, PeerAdmissionResource, recorder.resource)
	assert.Equal(t, PeerAdmissionAction, recorder.action)
	require.NotNil(t, recorder.identity)
	assert.Equal(t, PeerAuthMethod, recorder.identity.Metadata["auth_method"])
	assert.Equal(t, strconv.Itoa(os.Geteuid()), recorder.identity.Metadata["uid"])

	recorder.err = nil
	conn, info, err = transport.ServerHandshake(acceptedUnixConn(t))
	require.NoError(t, err)
	assert.NotNil(t, conn)
	assert.IsType(t, peerCredentialAuthInfo{}, info)
}
