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

package ssh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// A gRPC dial with a user key and service-scope pins never reads another
// service owner's pins: with two service owners, the pin of the owner the
// dial did not name is not accepted, whether the dial names no host-key
// owner or names the other owner.
func TestGRPCSessionDial_ServicePinsOfAnotherOwnerRefused(t *testing.T) {
	client := newGRPCSSHFixture(t)
	target := newTargetSSHServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	genned, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "ssh", Algorithm: "ed25519",
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	host, port := target.hostPort()

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := gossh.NewPublicKey(otherPub)
	if err != nil {
		t.Fatal(err)
	}
	// svc-a pins another host only; svc-b pins this host's real key.
	for _, pin := range []struct {
		owner, host string
		key         gossh.PublicKey
	}{{"svc-a", "other.invalid", otherKey}, {"svc-b", host, target.signer.PublicKey()}} {
		if err := client.KnownHosts().Add(ctx, sdkssh.AddKnownHostRequest{
			Scope: "service", Owner: pin.owner, Host: pin.host,
			PublicKey: authorizedKeyLine(pin.key),
		}); err != nil {
			t.Fatalf("KnownHosts.Add(%s): %v", pin.owner, err)
		}
	}

	// The owner that pinned the host key is accepted.
	sess, err := client.Session().Dial(ctx, sdkssh.SessionDialRequest{
		KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
		HostKeyScope: "service", HostKeyOwner: "svc-b",
		Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
	})
	if err != nil {
		if handshakeBlockedByFIPS(t, err) {
			return
		}
		t.Fatalf("dial with the pinning owner: %v", err)
	}
	_ = sess.Close()

	for _, hostOwner := range []string{"", "svc-a"} {
		sess, err := client.Session().Dial(ctx, sdkssh.SessionDialRequest{
			KeyScope: "user", KeyOwner: "alice", KeyName: genned.Name,
			HostKeyScope: "service", HostKeyOwner: hostOwner,
			Host: host, Port: port, User: "testuser", TimeoutSeconds: 5,
		})
		if err == nil {
			_ = sess.Close()
			t.Fatalf("dial with host-key owner %q accepted the pin of svc-b", hostOwner)
		}
	}
}
