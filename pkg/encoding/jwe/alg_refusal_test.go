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

package jwe

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
)

// The vectors in this file are built at run time from random keys: no key,
// wrapped key or ciphertext is a literal in the source.

// randomBytes returns n bytes from crypto/rand.
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

// b64 is the unpadded base64url encoding JWE uses.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// protectedHeader encodes a JWE protected header with the given alg and enc
// A128GCM.
func protectedHeader(t *testing.T, alg string) string {
	t.Helper()
	h, err := json.Marshal(map[string]string{"alg": alg, "enc": "A128GCM"})
	if err != nil {
		t.Fatalf("json.Marshal header: %v", err)
	}
	return b64(h)
}

// headerOnlyCompact builds a compact JWE whose header names alg and whose
// other parts are random. Decrypt must refuse it on the header alone, so it
// stands in for a vector go-jose will not encrypt (RSA1_5, or any alg under
// GODEBUG=fips140=only, which refuses the encryption before the parser is
// ever reached).
func headerOnlyCompact(t *testing.T, alg string) string {
	t.Helper()
	return strings.Join([]string{
		protectedHeader(t, alg),
		b64(randomBytes(t, 24)),
		b64(randomBytes(t, 12)),
		b64(randomBytes(t, 7)),
		b64(randomBytes(t, 16)),
	}, ".")
}

// encryptA128KW encrypts plaintext under kek with A128KW/A128GCM.
func encryptA128KW(kek, plaintext []byte) (*jose.JSONWebEncryption, error) {
	enc, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{Algorithm: jose.A128KW, Key: kek}, nil)
	if err != nil {
		return nil, err
	}
	return enc.Encrypt(plaintext)
}

// pbes2JWE encrypts "refused" under PBES2-HS256+A128KW with password, or
// falls back to a header-only vector when go-jose refuses the encryption.
func pbes2JWE(t *testing.T, password []byte) string {
	t.Helper()
	compact, ok := requireJWE(t, string(jose.PBES2_HS256_A128KW), string(jose.A128GCM), func() (string, error) {
		enc, err := jose.NewEncrypter(jose.A128GCM, jose.Recipient{
			Algorithm:  jose.PBES2_HS256_A128KW,
			Key:        password,
			PBES2Count: 1000,
		}, nil)
		if err != nil {
			return "", err
		}
		obj, err := enc.Encrypt([]byte("refused"))
		if err != nil {
			return "", err
		}
		return obj.CompactSerialize()
	})
	if !ok {
		return headerOnlyCompact(t, string(jose.PBES2_HS256_A128KW))
	}
	return compact
}

// jsonJWE returns a JSON-serialized JWE under allowed algorithms (A128KW,
// A128GCM, plaintext "refused") for a fresh random key, and that key. When
// go-jose refuses the encryption, the JSON object is built from the header
// and random parts.
func jsonJWE(t *testing.T) (string, []byte) {
	t.Helper()
	kek := randomBytes(t, 16)
	full, ok := requireJWE(t, string(jose.A128KW), string(jose.A128GCM), func() (string, error) {
		obj, err := encryptA128KW(kek, []byte("refused"))
		if err != nil {
			return "", err
		}
		return obj.FullSerialize(), nil
	})
	if ok {
		return full, kek
	}
	forged, err := json.Marshal(map[string]string{
		"protected":     protectedHeader(t, string(jose.A128KW)),
		"encrypted_key": b64(randomBytes(t, 24)),
		"iv":            b64(randomBytes(t, 12)),
		"ciphertext":    b64(randomBytes(t, 7)),
		"tag":           b64(randomBytes(t, 16)),
	})
	if err != nil {
		t.Fatalf("json.Marshal JWE: %v", err)
	}
	return string(forged), kek
}

// TestDecrypt_RefusesTheJSONSerialization proves that Decrypt refuses a
// JSON-serialized JWE at the parse step even when its algorithms are allowed
// and the caller holds the right key.
func TestDecrypt_RefusesTheJSONSerialization(t *testing.T) {
	serialized, key := jsonJWE(t)
	if !strings.HasPrefix(serialized, "{") {
		t.Fatalf("jsonJWE did not build a JSON serialization: %q", serialized)
	}
	_, err := NewDecrypter().Decrypt(serialized, key)
	if err == nil {
		t.Fatal("Decrypt accepted a JSON-serialized JWE")
	}
	if !strings.Contains(err.Error(), "failed to parse JWE") {
		t.Fatalf("Decrypt refused the JSON JWE at the wrong step: %v", err)
	}
}

// TestDecrypt_RefusesAKeyAlgorithmOutsideTheAllowList proves that Decrypt's
// parse step refuses a well-formed JWE whose "alg" is not in its key
// algorithm allow-list, before any key is used.
func TestDecrypt_RefusesAKeyAlgorithmOutsideTheAllowList(t *testing.T) {
	password := []byte(b64(randomBytes(t, 18)))

	cases := []struct {
		name string
		jwe  string
	}{
		{"RSA1_5", headerOnlyCompact(t, string(jose.RSA1_5))},
		{"PBES2-HS256+A128KW", pbes2JWE(t, password)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewDecrypter().Decrypt(tc.jwe, password)
			if err == nil {
				t.Fatalf("Decrypt accepted a JWE with alg %s", tc.name)
			}
			if !strings.Contains(err.Error(), "failed to parse JWE") {
				t.Fatalf("Decrypt refused alg %s at the wrong step: %v", tc.name, err)
			}
		})
	}

	t.Run("A128KW is accepted", func(t *testing.T) {
		kek := randomBytes(t, 16)
		compact, ok := requireJWE(t, string(jose.A128KW), string(jose.A128GCM), func() (string, error) {
			obj, err := encryptA128KW(kek, []byte("refused"))
			if err != nil {
				return "", err
			}
			return obj.CompactSerialize()
		})
		if !ok {
			return
		}
		got, err := NewDecrypter().Decrypt(compact, kek)
		if err != nil {
			t.Fatalf("Decrypt refused an allowed alg: %v", err)
		}
		if string(got) != "refused" {
			t.Fatalf("Decrypt returned %q", got)
		}
	})
}
