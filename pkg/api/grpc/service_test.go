// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package grpc

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestAlgorithmString(t *testing.T) {
	tests := []struct {
		name     string
		attrs    *types.KeyAttributes
		expected string
	}{
		{
			name: "Symmetric algorithm",
			attrs: &types.KeyAttributes{
				SymmetricAlgorithm: types.SymmetricAES256GCM,
			},
			expected: string(types.SymmetricAES256GCM),
		},
		{
			name: "RSA algorithm",
			attrs: &types.KeyAttributes{
				KeyAlgorithm: x509.RSA,
			},
			expected: x509.RSA.String(),
		},
		{
			name: "ECDSA algorithm",
			attrs: &types.KeyAttributes{
				KeyAlgorithm: x509.ECDSA,
			},
			expected: x509.ECDSA.String(),
		},
		{
			name: "Ed25519 algorithm",
			attrs: &types.KeyAttributes{
				KeyAlgorithm: x509.Ed25519,
			},
			expected: x509.Ed25519.String(),
		},
		{
			name: "Unknown algorithm",
			attrs: &types.KeyAttributes{
				KeyAlgorithm: x509.UnknownPublicKeyAlgorithm,
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := tt.attrs.AlgorithmString()
			if result != tt.expected {
				t.Errorf("Expected %q, got %q", tt.expected, result)
			}
		})
	}

	// A descriptor claiming both families must display the family
	// KeyAttributes.ID addresses it under. This transport's local
	// getAlgorithmString used to give SymmetricAlgorithm precedence over
	// KeyAlgorithm — the opposite of ID's order (go-xkms#336). The expected
	// value is computed from ID's own resolution (its final colon-separated
	// segment, lowercased there for storage) rather than hardcoded.
	t.Run("Two-family descriptor agrees with ID", func(t *testing.T) {
		attrs := &types.KeyAttributes{
			SymmetricAlgorithm: types.SymmetricAES256GCM,
			KeyAlgorithm:       x509.RSA,
		}
		id := attrs.ID()
		want := id[strings.LastIndex(id, ":")+1:]
		result := attrs.AlgorithmString()
		if !strings.EqualFold(result, want) {
			t.Errorf("displayed algorithm %q disagrees with ID's family %q", result, want)
		}
	})
}
