//go:build codec_json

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

package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCompareKeyMaps_MismatchedKeyTypes90(t *testing.T) {
	key1 := map[string]interface{}{"kty": "EC"}
	key2 := map[string]interface{}{"kty": "RSA"}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCompareKeyMaps_RSAKeysMismatch90(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus1",
		"e":   "exponent",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus2",
		"e":   "exponent",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCompareKeyMaps_OKPKeysMismatch90(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "public1",
	}
	key2 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed448",
		"x":   "public1",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

// TestCompareKeyMapsOKPType tests compareKeyMaps with OKP (Ed25519) keys
func TestCompareKeyMapsOKPType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "test-x-value",
	}
	key2 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "test-x-value",
	}

	assert.True(t, compareKeyMaps(key1, key2))

	// Different x value
	key3 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "different-x",
	}
	assert.False(t, compareKeyMaps(key1, key3))
}

// TestCompareKeyMapsUnknownType tests compareKeyMaps with unknown key type
func TestCompareKeyMapsUnknownType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "unknown",
		"foo": "bar",
	}
	key2 := map[string]interface{}{
		"kty": "unknown",
		"foo": "bar",
	}

	// Unknown types fall through to default case which returns false
	assert.False(t, compareKeyMaps(key1, key2))
}

// TestCompareKeyMapsWithDifferentKeys tests compareKeyMaps with different key sets
func TestCompareKeyMapsWithDifferentKeys(t *testing.T) {
	map1 := map[string]interface{}{
		"kty": "EC",
		"x":   "test-x",
	}
	map2 := map[string]interface{}{
		"kty": "EC",
		"y":   "test-y", // Different key
	}

	result := compareKeyMaps(map1, map2)
	assert.False(t, result)
}

func TestCompareKeyMaps_RSAKeys(t *testing.T) {
	// Test RSA key comparison
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-modulus",
		"e":   "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-modulus",
		"e":   "AQAB",
	}

	assert.True(t, compareKeyMaps(key1, key2))

	// Different modulus
	key3 := map[string]interface{}{
		"kty": "RSA",
		"n":   "different-modulus",
		"e":   "AQAB",
	}
	assert.False(t, compareKeyMaps(key1, key3))
}

func TestCompareKeyMaps_ECKeys(t *testing.T) {
	// Test EC key comparison
	key1 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x",
		"y":   "test-y",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x",
		"y":   "test-y",
	}

	assert.True(t, compareKeyMaps(key1, key2))

	// Different curve
	key3 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-384",
		"x":   "test-x",
		"y":   "test-y",
	}
	assert.False(t, compareKeyMaps(key1, key3))
}

func TestCompareKeyMaps_OKPKeys(t *testing.T) {
	// Test OKP (EdDSA) key comparison
	key1 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "test-x",
	}
	key2 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "test-x",
	}

	assert.True(t, compareKeyMaps(key1, key2))

	// Different x
	key3 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "different-x",
	}
	assert.False(t, compareKeyMaps(key1, key3))
}

func TestCompareKeyMaps_UnsupportedKeyType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "unsupported",
	}
	key2 := map[string]interface{}{
		"kty": "unsupported",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCompareKeyMaps_DifferentKeyTypes(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test",
		"e":   "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test",
		"y":   "test",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCompareKeyMaps_MissingKty(t *testing.T) {
	key1 := map[string]interface{}{
		"n": "test",
		"e": "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test",
		"e":   "AQAB",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

// TestCompareKeyMaps_OKPKey tests compareKeyMaps with OKP (EdDSA) keys
func TestCompareKeyMaps_OKPKey(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "testXValue12345",
	}
	key2 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "testXValue12345",
	}
	key3 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "differentXValue",
	}

	assert.True(t, compareKeyMaps(key1, key2))
	assert.False(t, compareKeyMaps(key1, key3))
}

// TestCompareKeyMaps_UnknownKeyType tests compareKeyMaps with unknown key type
func TestCompareKeyMaps_UnknownKeyType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "UNKNOWN",
		"x":   "testValue",
	}
	key2 := map[string]interface{}{
		"kty": "UNKNOWN",
		"x":   "testValue",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

// TestCompareKeyMaps_MismatchedKeyTypes tests compareKeyMaps with different key types
func TestCompareKeyMaps_MismatchedKeyTypes(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
		"e":   "exponent",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x-coord",
		"y":   "y-coord",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

// TestCompareKeyMaps_MissingKtyInBothKeys tests compareKeyMaps when kty is missing
func TestCompareKeyMaps_MissingKtyInBothKeys(t *testing.T) {
	key1 := map[string]interface{}{
		"n": "modulus",
		"e": "exponent",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
		"e":   "exponent",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCompareKeyMaps_RSAKeys_Cov91(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-modulus-value",
		"e":   "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-modulus-value",
		"e":   "AQAB",
	}
	key3 := map[string]interface{}{
		"kty": "RSA",
		"n":   "different-modulus",
		"e":   "AQAB",
	}

	assert.True(t, compareKeyMaps(key1, key2))
	assert.False(t, compareKeyMaps(key1, key3))
}

// TestCompareKeyMaps_ECKeys_Cov91 tests compareKeyMaps with EC keys
func TestCompareKeyMaps_ECKeys_Cov91(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x-value",
		"y":   "test-y-value",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x-value",
		"y":   "test-y-value",
	}
	key3 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "different-x",
		"y":   "test-y-value",
	}

	assert.True(t, compareKeyMaps(key1, key2))
	assert.False(t, compareKeyMaps(key1, key3))
}

func TestCompareKeyMaps_InvalidKtyTypeValue(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": 123,
		"n":   "modulus",
		"e":   "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
		"e":   "AQAB",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCoveragePush_CompareKeyMaps_RSA(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
		"e":   "AQAB",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
		"e":   "AQAB",
	}

	assert.True(t, compareKeyMaps(key1, key2))
}

func TestCoveragePush_CompareKeyMaps_EC(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x",
		"y":   "y",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x",
		"y":   "y",
	}

	assert.True(t, compareKeyMaps(key1, key2))
}

func TestCoveragePush_CompareKeyMaps_OKP(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "pubkey",
	}
	key2 := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "pubkey",
	}

	assert.True(t, compareKeyMaps(key1, key2))
}

func TestCoveragePush_CompareKeyMaps_UnknownType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "UNKNOWN",
	}
	key2 := map[string]interface{}{
		"kty": "UNKNOWN",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}

func TestCoveragePush_CompareKeyMaps_MissingKty(t *testing.T) {
	key1 := map[string]interface{}{
		"n": "modulus",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus",
	}

	assert.False(t, compareKeyMaps(key1, key2))
}
