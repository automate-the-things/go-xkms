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
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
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
// QUIC transport unchanged, in a set request and in a policy read back,
// between a connected client and an HTTP/3 listener.
func TestCryptoPolicy_RoundTrip(t *testing.T) {
	ca := newTestCA(t)
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	srv := &http3.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, "server", true)}},
		Handler:   cryptoPolicyHandler(),
	}
	go func() { _ = srv.Serve(udpConn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})
	cfg := transport.DefaultConfig()
	cfg.Address = udpConn.LocalAddr().String()
	cfg.TLSEnabled = true
	cfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: ca.pool()}
	tr, err := NewWithConfig(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, tr.Connect(ctx))
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	doc := fullCryptoPolicy()

	set, err := tr.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: doc})
	require.NoError(t, err)
	want := &transport.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: doc}
	assert.Equal(t, want, set)

	got, err := tr.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: "tenant", Tenant: "acme"})
	require.NoError(t, err)
	assert.Equal(t, want, got)
	require.Len(t, got.Policy.Uses, 1)
	assert.Equal(t, "hybrid", got.Policy.DefaultClass)
	assert.Equal(t, "classical", got.Policy.Uses[0].Class)
	assert.Equal(t, "ECDSA-SHA384", got.Policy.Uses[0].Default)
}
