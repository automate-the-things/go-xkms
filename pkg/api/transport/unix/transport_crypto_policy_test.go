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

package unix

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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

// CryptoPolicySet stores the request's policy one revision on.
func (s *mockKeystoreServer) CryptoPolicySet(_ context.Context, req *pb.CryptoPolicySetRequest) (*pb.CryptoPolicy, error) {
	stored := &pb.CryptoPolicy{Scope: req.GetScope(), Tenant: req.GetTenant(), Revision: req.GetRevision() + 1, Policy: req.GetPolicy()}
	s.cryptoPolicy.Store(stored)
	return stored, nil
}

// CryptoPolicyGet returns the policy the last CryptoPolicySet stored for the
// scope and tenant asked for.
func (s *mockKeystoreServer) CryptoPolicyGet(_ context.Context, req *pb.CryptoPolicyRequest) (*pb.CryptoPolicy, error) {
	stored := s.cryptoPolicy.Load()
	if stored == nil || stored.GetScope() != req.GetScope() || stored.GetTenant() != req.GetTenant() {
		return nil, status.Error(codes.NotFound, "no such policy")
	}
	return stored, nil
}

// TestCryptoPolicy_RoundTrip proves every field of a policy crosses the
// Unix-socket transport unchanged, in a set request and in a policy read
// back, between a connected client and a server on a real socket.
func TestCryptoPolicy_RoundTrip(t *testing.T) {
	tr, err := New(transport.WithAddress(unixSocketServer(t, &mockKeystoreServer{})))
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
