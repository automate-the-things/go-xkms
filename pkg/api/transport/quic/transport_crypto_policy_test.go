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

package quic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// fullCryptoPolicy is a policy with every field of the document set.
func fullCryptoPolicy() *transport.CryptoPolicyDocument {
	return &transport.CryptoPolicyDocument{
		DefaultClass: "hybrid",
		Uses: []transport.CryptoPolicyUse{{
			Use:           "key-service-signature",
			Allowed:       []string{"ECDSA-SHA384", "ECDSA-SHA256"},
			MinStrength:   128,
			MinRSAModulus: 3072,
			MinHashOutput: 256,
			RequiredClass: "classical",
			Class:         "classical",
			Default:       "ECDSA-SHA384",
			Retired: []transport.CryptoPolicyRetirement{
				{Name: "ECDSA-SHA256", VerifyUntil: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)},
			},
		}},
	}
}

// cryptoPolicyHandler serves the crypto-policy route over one stored policy:
// PUT stores the body one revision on, GET returns it for its own scope and
// tenant.
func cryptoPolicyHandler() http.Handler {
	var stored atomic.Pointer[transport.CryptoPolicy]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var result any
		switch {
		case r.URL.Path == "/health":
			result = map[string]string{"status": "healthy", "version": "1.0.0"}
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/crypto-policy":
			var req transport.CryptoPolicySetRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			p := &transport.CryptoPolicy{Scope: req.Scope, Tenant: req.Tenant, Revision: req.Revision + 1, Policy: req.Policy}
			stored.Store(p)
			result = p
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/crypto-policy":
			p := stored.Load()
			if q := r.URL.Query(); p == nil || q.Get("scope") != p.Scope || q.Get("tenant") != p.Tenant {
				http.Error(w, "no such policy", http.StatusNotFound)
				return
			}
			result = p
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	})
}

// TestCryptoPolicy_RoundTrip proves every field of a policy crosses the
// QUIC transport unchanged, in a set request and in a policy read back.
func TestCryptoPolicy_RoundTrip(t *testing.T) {
	srv := httptest.NewTLSServer(cryptoPolicyHandler())
	defer srv.Close()
	tr := &Transport{config: transport.DefaultConfig(), httpClient: srv.Client(), baseURL: srv.URL, connected: true}
	ctx := context.Background()
	doc := fullCryptoPolicy()

	set, err := tr.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: doc})
	require.NoError(t, err)
	want := &transport.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: doc}
	assert.Equal(t, want, set)

	got, err := tr.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: "tenant", Tenant: "acme"})
	require.NoError(t, err)
	assert.Equal(t, want, got)
}
