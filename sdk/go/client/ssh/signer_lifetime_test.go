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
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// newRESTSSHSignerFixture serves an embedded SSH client over REST.
func newRESTSSHSignerFixture(t *testing.T) sdkssh.Client {
	t.Helper()
	embedded, err := sdkssh.NewEmbedded(sdkssh.EmbeddedOptions{Stores: newStores(t)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	t.Cleanup(func() { _ = embedded.Close() })
	handlers, err := rest.NewSSHHandlers(embedded, nil)
	if err != nil {
		t.Fatalf("NewSSHHandlers: %v", err)
	}
	r := chi.NewRouter()
	handlers.Register(r)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// A remote signer outlives the context of the key lookup that returned
// it: cancelling that context does not fail later signatures, on any
// network transport.
func TestRemoteSigner_OutlivesLookupContext(t *testing.T) {
	for name, fixture := range map[string]func(*testing.T) sdkssh.Client{
		"rest": newRESTSSHSignerFixture,
		"grpc": newGRPCSSHFixture,
		"mcp":  newMCPSSHFixture,
	} {
		t.Run(name, func(t *testing.T) {
			client := fixture(t)
			setup, cancelSetup := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancelSetup()
			if _, err := client.Keys().Generate(setup, sdkssh.GenerateRequest{
				Scope: "user", Owner: "alice", Name: "laptop", Algorithm: "ed25519",
			}); err != nil {
				t.Fatalf("Generate: %v", err)
			}

			lookup, cancelLookup := context.WithCancel(context.Background())
			signer, err := client.Keys().Signer(lookup, sdkssh.GetKeyRequest{Scope: "user", Owner: "alice", Name: "laptop"})
			if err != nil {
				t.Fatalf("Signer: %v", err)
			}
			cancelLookup()

			data := []byte("challenge")
			sig, err := signer.Sign(rand.Reader, data)
			if err != nil {
				t.Fatalf("Sign after the lookup context ended: %v", err)
			}
			if err := signer.PublicKey().Verify(data, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}
