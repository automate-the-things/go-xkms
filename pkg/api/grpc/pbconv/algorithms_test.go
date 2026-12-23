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

package pbconv

import (
	"testing"

	"github.com/stretchr/testify/assert"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestAlgorithmLists_RoundTrip proves every discovery list and the allowed
// set survive the gRPC wire, and an anonymous answer stays without one.
func TestAlgorithmLists_RoundTrip(t *testing.T) {
	in := &types.AlgorithmsResponse{
		Signatures:      []string{"ECDSA-SHA384", "ML-DSA-65"},
		Hashes:          []string{"SHA-384", "SHA-512"},
		AEADs:           []string{"AES-256-GCM"},
		KeyWraps:        []string{"AES_256_KWP"},
		Suites:          []string{"DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"},
		LUKS2Ciphers:    []string{"aes-cbc-essiv:sha256", "aes-xts-plain64"},
		LUKS2KeySizes:   []string{"256", "512"},
		LUKS2KDFs:       []string{"argon2i", "argon2id", "pbkdf2"},
		LUKS2Integrity:  []string{"none"},
		OCICryptCiphers: []string{"AES_256_CTR_HMAC_SHA256"},
		Allowed: &types.AllowedAlgorithms{Tenant: "tenant-a", Uses: []types.AllowedUse{
			{Use: "measurement-log-digest", Allowed: []string{"SHA-512"}, Default: "SHA-512"},
			{Use: "stored-secret", Allowed: []string{}},
		}},
	}
	wire := &pb.AlgorithmsResponse{}
	AlgorithmListsToProto(in, wire)
	out := &types.AlgorithmsResponse{}
	AlgorithmListsFromProto(wire, out)

	assert.Equal(t, in.Signatures, out.Signatures)
	assert.Equal(t, in.Hashes, out.Hashes)
	assert.Equal(t, in.AEADs, out.AEADs)
	assert.Equal(t, in.KeyWraps, out.KeyWraps)
	assert.Equal(t, in.Suites, out.Suites)
	assert.Equal(t, in.LUKS2Ciphers, out.LUKS2Ciphers)
	assert.Equal(t, in.LUKS2KeySizes, out.LUKS2KeySizes)
	assert.Equal(t, in.LUKS2KDFs, out.LUKS2KDFs)
	assert.Equal(t, in.LUKS2Integrity, out.LUKS2Integrity)
	assert.Equal(t, in.OCICryptCiphers, out.OCICryptCiphers)
	if assert.NotNil(t, out.Allowed) {
		assert.Equal(t, "tenant-a", out.Allowed.Tenant)
		assert.Len(t, out.Allowed.Uses, 2)
		assert.Equal(t, in.Allowed.Uses[0], out.Allowed.Uses[0])
		assert.Equal(t, "stored-secret", out.Allowed.Uses[1].Use)
		assert.Empty(t, out.Allowed.Uses[1].Allowed)
		assert.Empty(t, out.Allowed.Uses[1].Default)
	}

	anon := &types.AlgorithmsResponse{}
	AlgorithmListsFromProto(&pb.AlgorithmsResponse{}, anon)
	assert.Nil(t, anon.Allowed)
}
