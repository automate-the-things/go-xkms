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
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// TestCryptoPolicy_RoundTripsThroughProto proves a set request and a policy
// survive the trip to protobuf and back, every field of a use included.
func TestCryptoPolicy_RoundTripsThroughProto(t *testing.T) {
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:           "key-service-signature",
		Allowed:       []string{"ECDSA-SHA384", "ECDSA-SHA256"},
		MinStrength:   128,
		MinRSAModulus: 3072,
		MinHashOutput: 384,
		RequiredClass: "classical",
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
