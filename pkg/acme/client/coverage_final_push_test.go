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

package client

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"math/big"
	"testing"
)

// =============================================================================
// encodePrivateKeyPEM ECDSA Marshal Error Path (line 245-247)
// =============================================================================

func TestEncodePrivateKeyPEM_ECDSAMarshalErrorCoverageFinal(t *testing.T) {
	// Create an ECDSA key with a nil curve to trigger the marshal error.
	// The raw X/Y/D fields are assigned directly and SA1019 is suppressed
	// deliberately: a key with NO curve cannot be produced by any supported
	// constructor -- ecdsa.ParseRawPrivateKey and ParseUncompressedPublicKey
	// both require a curve and validate against it -- and a key that fails to
	// marshal is precisely the input this error path exists to handle.
	invalidKey := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: nil,           // Invalid curve
			X:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
			Y:     big.NewInt(1), //nolint:staticcheck // SA1019: see above
		},
		D: big.NewInt(1), //nolint:staticcheck // SA1019: see above
	}

	_, err := encodePrivateKeyPEM(invalidKey)
	if err == nil {
		t.Error("expected error for invalid ECDSA key")
	}
}

// =============================================================================
// encodePrivateKeyPEM Ed25519 Success Path (line 252-260)
// =============================================================================

func TestEncodePrivateKeyPEM_Ed25519SuccessCoverageFinal(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ed25519 key: %v", err)
	}

	pemData, err := encodePrivateKeyPEM(priv)
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(pemData) == 0 {
		t.Error("expected non-empty PEM output")
	}

	// Verify PEM structure
	block, _ := pem.Decode(pemData)
	if block == nil {
		t.Error("expected valid PEM block")
		return
	}
	if block.Type != "PRIVATE KEY" {
		t.Errorf("expected type 'PRIVATE KEY', got %s", block.Type)
	}
}
