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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// A REST signer bounded per signature (BoundSigner): a sign request the
// server never answers ends at the bound, instead of hanging the
// handshake that called it (Codex rounds 4 and 5 on #2360).
func TestRESTSigner_StalledSignEndsAtItsBound(t *testing.T) {
	embedded, err := sdkssh.NewEmbedded(sdkssh.EmbeddedOptions{Stores: newStores(t)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	defer func() { _ = embedded.Close() }()
	handlers, err := rest.NewSSHHandlers(embedded, nil)
	if err != nil {
		t.Fatalf("NewSSHHandlers: %v", err)
	}
	r := chi.NewRouter()
	handlers.Register(r)
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/sign") {
			select {
			case <-req.Context().Done():
			case <-stop:
			}
			return
		}
		r.ServeHTTP(w, req)
	}))
	defer srv.Close()
	defer close(stop)
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	defer func() { _ = client.Close() }()

	setup, cancelSetup := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSetup()
	if _, err := client.Keys().Generate(setup, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Algorithm: "ed25519",
	}); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	remote, err := client.Keys().Signer(setup, sdkssh.GetKeyRequest{Scope: "user", Owner: "alice", Name: "laptop"})
	if err != nil {
		t.Fatalf("Signer: %v", err)
	}
	signer := sdkssh.BoundSigner(remote, 300*time.Millisecond)
	done := make(chan error, 1)
	go func() {
		_, err := signer.Sign(rand.Reader, []byte("challenge"))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a sign the server never answered succeeded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stalled sign did not end with the signer's context")
	}
}
