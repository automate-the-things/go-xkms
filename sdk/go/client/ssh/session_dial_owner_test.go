// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package ssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// ownerRecordingKeys answers Signer with a fresh key; the other KeysClient
// methods are not reached by a dial.
type ownerRecordingKeys struct {
	KeysClient
	signer gossh.Signer
}

func (k *ownerRecordingKeys) Signer(context.Context, GetKeyRequest) (gossh.Signer, error) {
	return k.signer, nil
}

// ownerRecordingHosts records the (scope, owner) the dial reads pins from.
type ownerRecordingHosts struct {
	KnownHostsClient
	scope, owner string
	called       bool
}

var errTestUnpinned = errors.New("unpinned")

func (h *ownerRecordingHosts) Callback(_ context.Context, scope, owner string) gossh.HostKeyCallback {
	h.scope, h.owner, h.called = scope, owner, true
	return func(string, net.Addr, gossh.PublicKey) error { return errTestUnpinned }
}

// closedPort returns a loopback port with nothing listening on it.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// A network dial with a tenant key and user-scope pins, and no host-key
// owner, sends no pin owner: the server resolves it to the caller. The
// tenant key owner names the tenant, never a user's pin store.
func TestDialNetworkSession_HostOwnerAcrossScopes(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		req       SessionDialRequest
		wantScope string
		wantOwner string
	}{
		{"tenant key, user pins reuse the explicit key owner", SessionDialRequest{KeyScope: "tenant", KeyOwner: "acme", KeyName: "k", HostKeyScope: "user"}, "user", "acme"},
		{"omitted tenant key owner, user pins default to the caller", SessionDialRequest{KeyScope: "tenant", KeyName: "k", HostKeyScope: "user"}, "user", ""},
		{"same scope inherits the key owner", SessionDialRequest{KeyScope: "user", KeyOwner: "alice", KeyName: "k"}, "user", "alice"},
		{"explicit host-key owner", SessionDialRequest{KeyScope: "tenant", KeyOwner: "acme", KeyName: "k", HostKeyScope: "user", HostKeyOwner: "bob"}, "user", "bob"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &ownerRecordingHosts{}
			req := tc.req
			req.Host, req.Port, req.User, req.TimeoutSeconds = "127.0.0.1", closedPort(t), "u", 2
			if _, err := dialNetworkSession(context.Background(), &ownerRecordingKeys{signer: signer}, hosts, req); err == nil {
				t.Fatal("dial to a closed port succeeded")
			}
			if !hosts.called {
				t.Fatal("dial read no host-key pins")
			}
			if hosts.scope != tc.wantScope || hosts.owner != tc.wantOwner {
				t.Fatalf("pins read from (%q, %q), want (%q, %q)", hosts.scope, hosts.owner, tc.wantScope, tc.wantOwner)
			}
		})
	}
}
