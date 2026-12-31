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

package mcp

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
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

// TestCryptoPolicy_RoundTrip proves every field of a policy crosses the
// MCP transport unchanged, in a set request and in a policy read back.
func TestCryptoPolicy_RoundTrip(t *testing.T) {
	var stored atomic.Pointer[pb.CryptoPolicy]
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		switch req.Method {
		case "health":
			d, _ := json.Marshal(map[string]string{"status": "ok", "version": "1.0.0"})
			return jsonrpcResponse{Result: d}
		case "CryptoPolicySet":
			var in pb.CryptoPolicySetRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			p := &pb.CryptoPolicy{Scope: in.GetScope(), Tenant: in.GetTenant(), Revision: in.GetRevision() + 1, Policy: in.GetPolicy()}
			stored.Store(p)
			return protoResult(p)
		case "CryptoPolicyGet":
			var in pb.CryptoPolicyRequest
			if err := protoParams(req, &in); err != nil {
				return jsonrpcResponse{ErrorText: err.Error()}
			}
			p := stored.Load()
			if p == nil || p.GetScope() != in.GetScope() || p.GetTenant() != in.GetTenant() {
				return jsonrpcResponse{ErrorText: "no such policy"}
			}
			return protoResult(p)
		}
		return jsonrpcResponse{ErrorText: "unexpected method " + req.Method}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()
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
