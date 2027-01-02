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

package mcp

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestAlgorithmString_SymmetricAlgorithm(t *testing.T) {
	attrs := &types.KeyAttributes{
		SymmetricAlgorithm: types.SymmetricAlgorithm("aes256-gcm"),
	}

	result := attrs.AlgorithmString()
	if result != "aes256-gcm" {
		t.Errorf("expected aes256-gcm, got %s", result)
	}
}

func TestAlgorithmString_AsymmetricAlgorithm(t *testing.T) {
	attrs := &types.KeyAttributes{
		KeyAlgorithm: x509.RSA,
	}

	result := attrs.AlgorithmString()
	if result != "RSA" {
		t.Errorf("expected RSA, got %s", result)
	}
}

func TestAlgorithmString_ECDSAAlgorithm(t *testing.T) {
	attrs := &types.KeyAttributes{
		KeyAlgorithm: x509.ECDSA,
	}

	result := attrs.AlgorithmString()
	if result != "ECDSA" {
		t.Errorf("expected ECDSA, got %s", result)
	}
}

func TestAlgorithmString_UnknownAlgorithm(t *testing.T) {
	attrs := &types.KeyAttributes{}

	result := attrs.AlgorithmString()
	if result != "" {
		t.Errorf("expected empty string, got %s", result)
	}
}

// TestAlgorithmString_AgreesWithID pins that the algorithm this transport
// displays for a two-family descriptor is the family KeyAttributes.ID
// addresses the key under. The MCP transport used to carry its own
// getAlgorithmString that gave SymmetricAlgorithm precedence over
// KeyAlgorithm — the opposite of ID's order (go-xkms#336).
func TestAlgorithmString_AgreesWithID(t *testing.T) {
	attrs := &types.KeyAttributes{
		SymmetricAlgorithm: types.SymmetricAlgorithm("chacha20-poly1305"),
		KeyAlgorithm:       x509.RSA,
	}

	// The expected family is whatever ID resolves for the same literal:
	// its final colon-separated segment (lowercased there for storage).
	id := attrs.ID()
	want := id[strings.LastIndex(id, ":")+1:]

	result := attrs.AlgorithmString()
	if !strings.EqualFold(result, want) {
		t.Errorf("displayed algorithm %q disagrees with ID's family %q", result, want)
	}
}
