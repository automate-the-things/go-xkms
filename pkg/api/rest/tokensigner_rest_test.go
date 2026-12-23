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

//go:build kubernetes

package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
)

// TestTokenSigner_OverRESTClient drives the Kubernetes token signer through
// the REST transport client against the key routes (#3375). REST requires
// the backend on every request, so an empty Config.Backend, the documented
// default, is refused at startup with ErrBackendRequired rather than failing
// later; with the backend named, the signer starts and signs.
func TestTokenSigner_OverRESTClient(t *testing.T) {
	f := newKeyVersionRESTFixture(t)
	f.router.Get("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})
	srv := httptest.NewServer(f.router)
	t.Cleanup(srv.Close)

	cfg := transport.DefaultConfig()
	cfg.Address = srv.URL
	client, err := resttransport.NewWithConfig(cfg)
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, client.Connect(ctx))
	t.Cleanup(func() { _ = client.Close() })

	_, err = client.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: "sa-signer", KeyType: "ECDSA", Algorithm: "ECDSA", Curve: "P-256",
	})
	require.NoError(t, err)

	_, err = tokensigner.New(ctx, &tokensigner.Config{Client: client, KeyID: "sa-signer", MaxTokenLifetime: time.Hour})
	require.ErrorIs(t, err, tokensigner.ErrBackendRequired)

	svc, err := tokensigner.New(ctx, &tokensigner.Config{
		Client: client, Backend: "software", KeyID: "sa-signer", MaxTokenLifetime: time.Hour,
	})
	require.NoError(t, err)
	resp, err := svc.Sign(ctx, &externaljwtv1.SignJWTRequest{Claims: "eyJzdWIiOiJ4In0"})
	require.NoError(t, err)
	require.NotEmpty(t, resp.GetSignature())
	keys, err := svc.FetchKeys(ctx, &externaljwtv1.FetchKeysRequest{})
	require.NoError(t, err)
	require.Len(t, keys.GetKeys(), 1)
	require.Equal(t, "sa-signer/1", keys.GetKeys()[0].GetKeyId())
}
