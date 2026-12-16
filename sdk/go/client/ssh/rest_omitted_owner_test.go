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
	"path"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// callerDefaultClient stands in for the tenancy layer: an omitted key
// owner on a lookup or a signer resolves to the caller ("alice").
type callerDefaultClient struct {
	sdkssh.Client
}

func (c callerDefaultClient) Keys() sdkssh.KeysClient {
	return callerDefaultKeys{c.Client.Keys()}
}

type callerDefaultKeys struct {
	sdkssh.KeysClient
}

func (k callerDefaultKeys) ExportPublic(ctx context.Context, req sdkssh.ExportRequest) (*sdkssh.PublicKey, error) {
	if req.Owner == "" {
		req.Owner = "alice"
	}
	return k.KeysClient.ExportPublic(ctx, req)
}

func (k callerDefaultKeys) Signer(ctx context.Context, req sdkssh.GetKeyRequest) (gossh.Signer, error) {
	if req.Owner == "" {
		req.Owner = "alice"
	}
	return k.KeysClient.Signer(ctx, req)
}

// A REST client with an omitted key owner exports and signs through a
// proxy that merges slashes (path.Clean before routing): the omitted
// owner has a route form that survives path normalisation.
func TestREST_OmittedOwnerSurvivesPathNormalisation(t *testing.T) {
	embedded, err := sdkssh.NewEmbedded(sdkssh.EmbeddedOptions{Stores: newStores(t)})
	if err != nil {
		t.Fatalf("NewEmbedded: %v", err)
	}
	defer func() { _ = embedded.Close() }()
	handlers, err := rest.NewSSHHandlers(callerDefaultClient{embedded}, nil)
	if err != nil {
		t.Fatalf("NewSSHHandlers: %v", err)
	}
	r := chi.NewRouter()
	handlers.Register(r)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.URL.Path = path.Clean(req.URL.Path)
		req.URL.RawPath = ""
		r.ServeHTTP(w, req)
	}))
	defer srv.Close()
	client, err := sdkssh.NewREST(sdkssh.RESTOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewREST: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Keys().Generate(ctx, sdkssh.GenerateRequest{
		Scope: "user", Owner: "alice", Name: "laptop", Algorithm: "ed25519",
	}); err != nil {
		t.Fatalf("Generate: %v", err)
	}

	if _, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Name: "laptop"}); err != nil {
		t.Fatalf("ExportPublic with an omitted owner: %v", err)
	}
	signer, err := client.Keys().Signer(ctx, sdkssh.GetKeyRequest{Scope: "user", Name: "laptop"})
	if err != nil {
		t.Fatalf("Signer with an omitted owner: %v", err)
	}
	data := []byte("challenge")
	sig, err := signer.Sign(rand.Reader, data)
	if err != nil {
		t.Fatalf("Sign with an omitted owner: %v", err)
	}
	if err := signer.PublicKey().Verify(data, sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}

	// Explicit owners keep their routes.
	if _, err := client.Keys().ExportPublic(ctx, sdkssh.ExportRequest{Scope: "user", Owner: "alice", Name: "laptop"}); err != nil {
		t.Fatalf("ExportPublic with an explicit owner: %v", err)
	}
}
