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

package pbconv

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// TestCryptoPolicy_RoundTripsThroughProto proves a set request and a policy
// survive the trip to protobuf and back, every field of a use included.
func TestCryptoPolicy_RoundTripsThroughProto(t *testing.T) {
	doc := &transport.CryptoPolicyDocument{DefaultClass: "hybrid", Uses: []transport.CryptoPolicyUse{{
		Use:           "key-service-signature",
		Allowed:       []string{"ECDSA-SHA384", "ECDSA-SHA256"},
		MinStrength:   128,
		MinRSAModulus: 3072,
		MinHashOutput: 384,
		RequiredClass: "classical",
		Class:         "classical",
		Default:       "ECDSA-SHA384",
		Retired: []transport.CryptoPolicyRetirement{
			{Name: "ECDSA-SHA256", VerifyUntil: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)},
			{Name: "ECDSA-SHA384"},
		},
	}}}

	req := &transport.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: doc}
	inProto, err := CryptoPolicySetRequestToProto(req)
	require.NoError(t, err)
	assert.Equal(t, req, CryptoPolicySetRequestFromProto(inProto))

	got := &transport.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: doc}
	outProto, err := CryptoPolicyToProto(got)
	require.NoError(t, err)
	assert.Equal(t, got, CryptoPolicyFromProto(outProto))

	empty := &transport.CryptoPolicy{Scope: "operator", Policy: &transport.CryptoPolicyDocument{}}
	emptyProto, err := CryptoPolicyToProto(empty)
	require.NoError(t, err)
	assert.Equal(t, empty, CryptoPolicyFromProto(emptyProto))

	assert.Nil(t, CryptoPolicySetRequestFromProto(nil))
	assert.Nil(t, CryptoPolicyFromProto(nil))
}

// fakePolicyRPC is the server side of the two CryptoPolicy RPCs: it keeps the
// requests it is sent and answers with reply or err.
type fakePolicyRPC struct {
	pb.KeystoreServiceClient

	reply *pb.CryptoPolicy
	err   error
	get   []*pb.CryptoPolicyRequest
	set   []*pb.CryptoPolicySetRequest
}

func (f *fakePolicyRPC) CryptoPolicyGet(_ context.Context, in *pb.CryptoPolicyRequest, _ ...grpc.CallOption) (*pb.CryptoPolicy, error) {
	f.get = append(f.get, in)
	return f.reply, f.err
}

func (f *fakePolicyRPC) CryptoPolicySet(_ context.Context, in *pb.CryptoPolicySetRequest, _ ...grpc.CallOption) (*pb.CryptoPolicy, error) {
	f.set = append(f.set, in)
	return f.reply, f.err
}

// TestCryptoPolicyClient proves the client the gRPC and Unix transports share
// sends each field of a request, returns each field of the answer, passes a
// server's error on, and sends nothing for a request it cannot carry.
func TestCryptoPolicyClient(t *testing.T) {
	ctx := context.Background()
	reply := &pb.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: &pb.CryptoPolicyDocument{
		DefaultClass: "hybrid",
		Uses: []*pb.CryptoPolicyUse{{
			Use: "key-service-signature", Allowed: []string{"ECDSA-SHA384"}, MinStrength: 128, MinRsaModulus: 3072,
			MinHashOutput: 384, RequiredClass: "classical", Class: "classical", Default: "ECDSA-SHA384",
			Retired: []*pb.CryptoPolicyRetirement{{Name: "ECDSA-SHA256"}},
		}},
	}}
	want := &transport.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: &transport.CryptoPolicyDocument{
		DefaultClass: "hybrid",
		Uses: []transport.CryptoPolicyUse{{
			Use: "key-service-signature", Allowed: []string{"ECDSA-SHA384"}, MinStrength: 128, MinRSAModulus: 3072,
			MinHashOutput: 384, RequiredClass: "classical", Class: "classical", Default: "ECDSA-SHA384",
			Retired: []transport.CryptoPolicyRetirement{{Name: "ECDSA-SHA256"}},
		}},
	}}

	t.Run("get", func(t *testing.T) {
		rpc := &fakePolicyRPC{reply: reply}
		got, err := CryptoPolicyClient{Client: rpc}.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: "tenant", Tenant: "acme"})
		require.NoError(t, err)
		assert.Equal(t, want, got)
		require.Len(t, rpc.get, 1)
		assert.True(t, proto.Equal(&pb.CryptoPolicyRequest{Scope: "tenant", Tenant: "acme"}, rpc.get[0]))
	})

	t.Run("set", func(t *testing.T) {
		rpc := &fakePolicyRPC{reply: reply}
		got, err := CryptoPolicyClient{Client: rpc}.CryptoPolicySet(ctx,
			&transport.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: want.Policy})
		require.NoError(t, err)
		assert.Equal(t, want, got)
		require.Len(t, rpc.set, 1)
		sent := &pb.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: reply.GetPolicy()}
		assert.True(t, proto.Equal(sent, rpc.set[0]), "sent %v", rpc.set[0])
	})

	t.Run("the server's error is returned", func(t *testing.T) {
		refused := errors.New("refused")
		c := CryptoPolicyClient{Client: &fakePolicyRPC{err: refused}}
		_, err := c.CryptoPolicyGet(ctx, &transport.CryptoPolicyRequest{Scope: "tenant"})
		require.ErrorIs(t, err, refused)
		_, err = c.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: "tenant", Policy: want.Policy})
		require.ErrorIs(t, err, refused)
	})

	t.Run("a request it cannot carry is not sent", func(t *testing.T) {
		rpc := &fakePolicyRPC{reply: reply}
		c := CryptoPolicyClient{Client: rpc}
		_, err := c.CryptoPolicyGet(ctx, nil)
		require.ErrorIs(t, err, ErrNilRequest)
		_, err = c.CryptoPolicySet(ctx, nil)
		require.ErrorIs(t, err, ErrNilRequest)
		_, err = c.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{Scope: "tenant", Policy: &transport.CryptoPolicyDocument{
			Uses: []transport.CryptoPolicyUse{{Use: "key-service-signature", MinStrength: -1}},
		}})
		require.ErrorIs(t, err, ErrCryptoPolicyMinimumOutOfRange)
		assert.Empty(t, rpc.get)
		assert.Empty(t, rpc.set)
	})
}

// TestCryptoPolicy_MinimumOutOfRangeRefused: a minimum the proto's int32 or
// the service's range cannot carry is refused, in either direction, never
// narrowed to a value the caller did not ask for.
func TestCryptoPolicy_MinimumOutOfRangeRefused(t *testing.T) {
	for name, use := range map[string]transport.CryptoPolicyUse{
		"strength above MaxInt32":     {Use: "key-service-signature", MinStrength: math.MaxInt32 + 1},
		"strength above the range":    {Use: "key-service-signature", MinStrength: cryptoagility.MaxPolicyBits + 1},
		"negative RSA modulus":        {Use: "key-service-signature", MinRSAModulus: -1},
		"hash output above the range": {Use: "key-service-signature", MinHashOutput: cryptoagility.MaxPolicyBits + 1},
	} {
		t.Run(name, func(t *testing.T) {
			doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{use}}
			_, err := CryptoPolicySetRequestToProto(&transport.CryptoPolicySetRequest{Scope: "operator", Policy: doc})
			require.ErrorIs(t, err, ErrCryptoPolicyMinimumOutOfRange)
			_, err = CryptoPolicyToProto(&transport.CryptoPolicy{Scope: "operator", Policy: doc})
			require.ErrorIs(t, err, ErrCryptoPolicyMinimumOutOfRange)
		})
	}

	// The top of the range is carried unchanged.
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{Use: "key-service-signature", MinStrength: cryptoagility.MaxPolicyBits}}}
	out, err := CryptoPolicySetRequestToProto(&transport.CryptoPolicySetRequest{Scope: "operator", Policy: doc})
	require.NoError(t, err)
	assert.Equal(t, cryptoagility.MaxPolicyBits, CryptoPolicySetRequestFromProto(out).Policy.Uses[0].MinStrength)
}
