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
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// A network dial reuses the concrete key owner for an omitted host-key
// owner (as SessionDialRequest documents), accepts an omitted owner for
// user-scope pins in any case the scope parser accepts, and still refuses
// an ownerless non-user pin store.
func TestDialNetworkSession_PinOwnerResolution(t *testing.T) {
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
		{"user key, service pins reuse the key owner",
			SessionDialRequest{KeyScope: "user", KeyOwner: "alice", KeyName: "k", HostKeyScope: "service"}, "service", "alice"},
		{"omitted owner, upper-case user pins",
			SessionDialRequest{KeyScope: "user", KeyName: "k", HostKeyScope: "USER"}, "user", ""},
		{"mixed-case key scope inherits the key owner",
			SessionDialRequest{KeyScope: "User", KeyOwner: "alice", KeyName: "k"}, "user", "alice"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hosts := &ownerRecordingHosts{}
			req := tc.req
			req.Host, req.Port, req.User, req.TimeoutSeconds = "127.0.0.1", closedPort(t), "u", 2
			_, err := dialNetworkSession(context.Background(), &ownerRecordingKeys{signer: signer}, hosts, req)
			var invalid *InvalidRequestError
			if errors.As(err, &invalid) {
				t.Fatalf("dial refused the request: %v", err)
			}
			if !hosts.called {
				t.Fatal("dial read no host-key pins")
			}
			if hosts.scope != tc.wantScope || hosts.owner != tc.wantOwner {
				t.Fatalf("pins read from (%q, %q), want (%q, %q)", hosts.scope, hosts.owner, tc.wantScope, tc.wantOwner)
			}
		})
	}

	t.Run("ownerless service pins are refused", func(t *testing.T) {
		hosts := &ownerRecordingHosts{}
		_, err := dialNetworkSession(context.Background(), &ownerRecordingKeys{signer: signer}, hosts, SessionDialRequest{
			KeyScope: "user", KeyName: "k", HostKeyScope: "Service",
			Host: "127.0.0.1", Port: closedPort(t), User: "u", TimeoutSeconds: 2,
		})
		var invalid *InvalidRequestError
		if !errors.As(err, &invalid) {
			t.Fatalf("dial = %v, want InvalidRequestError", err)
		}
		if hosts.called {
			t.Fatal("an ownerless service-scope dial read pins")
		}
	})
}

// The tenancy and network clients share one rule.
func TestResolveHostKeyOwner(t *testing.T) {
	cases := []struct {
		keyScope, keyOwner, hostScope, hostOwner string
		wantScope, wantOwner                     string
		wantErr                                  bool
	}{
		{"user", "alice", "service", "", "service", "alice", false},
		{"user", "", "USER", "", "user", "", false},
		// An explicit key owner is the documented fallback for an omitted
		// host-key owner, across scopes too: dropping it would verify the
		// host against the caller's pins instead.
		{"tenant", "acme", "user", "", "user", "acme", false},
		{"tenant", "", "user", "", "user", "", false},
		{"tenant", "acme", "user", "bob", "user", "bob", false},
		{"User", "alice", "", "", "user", "alice", false},
		{"user", "", "service", "", "", "", true},
	}
	for _, tc := range cases {
		scope, owner, err := resolveHostKeyOwner(tc.keyScope, tc.keyOwner, tc.hostScope, tc.hostOwner)
		if (err != nil) != tc.wantErr {
			t.Fatalf("%+v: err = %v, wantErr %v", tc, err, tc.wantErr)
		}
		if !tc.wantErr && (scope != tc.wantScope || owner != tc.wantOwner) {
			t.Fatalf("%+v: got (%q, %q)", tc, scope, owner)
		}
	}
}

// A supplied host-key scope is parsed, never treated as omitted: a
// whitespace-only or unknown scope is refused rather than inheriting the
// key scope.
func TestResolveHostKeyOwner_SuppliedScopeParsed(t *testing.T) {
	for _, hs := range []string{" ", "\t", "galaxy"} {
		_, _, err := resolveHostKeyOwner("user", "alice", hs, "")
		var scopeErr *InvalidScopeError
		if !errors.As(err, &scopeErr) {
			t.Fatalf("resolveHostKeyOwner(host scope %q) = %v, want InvalidScopeError", hs, err)
		}
	}
	_, _, err := resolveHostKeyOwner("galaxy", "alice", "", "")
	var scopeErr *InvalidScopeError
	if !errors.As(err, &scopeErr) {
		t.Fatalf("resolveHostKeyOwner(key scope galaxy) = %v, want InvalidScopeError", err)
	}
}
