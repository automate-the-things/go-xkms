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
	"errors"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// TestGRPCAuthorizedKeys_OwnerlessByNameRefused drives the SDK gRPC client
// against the real gRPC Service: a by-name authorized-key Get or Remove with
// no owner is refused as an invalid request, never answered with (or applied
// to) another owner's entry of the same name.
func TestGRPCAuthorizedKeys_OwnerlessByNameRefused(t *testing.T) {
	client := newGRPCSSHFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.AuthorizedKeys().Add(ctx, sdkssh.AddAuthorizedKeyRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Line: authorizedKeyLine(key),
	}); err != nil {
		t.Fatalf("AuthorizedKeys.Add: %v", err)
	}

	var invalid *sdkssh.InvalidRequestError

	entry, err := client.AuthorizedKeys().Get(ctx, "user", "", "laptop")
	if err == nil || entry != nil {
		t.Fatalf("ownerless Get answered entry %+v (err %v)", entry, err)
	}
	if !errors.As(err, &invalid) {
		t.Fatalf("ownerless Get: want *InvalidRequestError, got %T: %v", err, err)
	}

	// The Remove RPC carries the empty owner to the server, which refuses it.
	err = client.AuthorizedKeys().Remove(ctx, "user", "", "laptop")
	if !errors.As(err, &invalid) {
		t.Fatalf("ownerless Remove: want the server's *InvalidRequestError, got %T: %v", err, err)
	}

	// The explicit owner still reaches the entry, which the refusals left intact.
	got, err := client.AuthorizedKeys().Get(ctx, "user", "alice", "laptop")
	if err != nil {
		t.Fatalf("Get with an explicit owner: %v", err)
	}
	if got.Owner != "alice" || got.Name != "laptop" {
		t.Fatalf("Get with an explicit owner returned %+v", got)
	}
}
