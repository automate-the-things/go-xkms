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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestCryptoPolicy_RoundTripsThroughProto proves a set request and a policy
// survive the trip to protobuf and back, every field of a use included.
func TestCryptoPolicy_RoundTripsThroughProto(t *testing.T) {
	doc := &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:           "signed-document",
		Allowed:       []string{"ECDSA-SHA384", "ECDSA-SHA256"},
		MinStrength:   128,
		RequiredClass: "classical",
		Retired: []transport.CryptoPolicyRetirement{
			{Name: "ECDSA-SHA256", VerifyUntil: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)},
			{Name: "ECDSA-SHA384"},
		},
	}}}

	req := &transport.CryptoPolicySetRequest{Scope: "tenant", Tenant: "acme", Revision: 4, Policy: doc}
	assert.Equal(t, req, CryptoPolicySetRequestFromProto(CryptoPolicySetRequestToProto(req)))

	got := &transport.CryptoPolicy{Scope: "tenant", Tenant: "acme", Revision: 5, Policy: doc}
	assert.Equal(t, got, CryptoPolicyFromProto(CryptoPolicyToProto(got)))

	empty := &transport.CryptoPolicy{Scope: "operator", Policy: &transport.CryptoPolicyDocument{}}
	assert.Equal(t, empty, CryptoPolicyFromProto(CryptoPolicyToProto(empty)))

	assert.Nil(t, CryptoPolicySetRequestFromProto(nil))
	assert.Nil(t, CryptoPolicyFromProto(nil))
}
