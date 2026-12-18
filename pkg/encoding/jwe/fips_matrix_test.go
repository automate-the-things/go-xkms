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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/stretchr/testify/require"
)

// gcmKeyAlgs are the key-management algorithms other than the ECDH-ES
// family this package offers with A*GCM content encryption.
var gcmKeyAlgs = []string{
	"RSA-OAEP", "RSA-OAEP-256",
	"A128KW", "A192KW", "A256KW",
	"A128GCMKW", "A192GCMKW", "A256GCMKW",
	"dir",
}

// fipsRefused reports whether GODEBUG=fips140=only refuses a JWE with this
// alg and enc: A*GCM content outside the ECDH-ES family and the A*GCMKW
// key wraps go through go-jose's cipher.NewGCM, and RSA-OAEP is SHA-1 OAEP
// (see requireJWE).
func fipsRefused(alg, enc string) bool {
	if alg == "RSA-OAEP" || strings.HasSuffix(alg, "GCMKW") {
		return true
	}
	if !strings.HasSuffix(enc, "GCM") {
		return false
	}
	for _, ecdhes := range ecdhesAlgs {
		if alg == ecdhes {
			return false
		}
	}
	return true
}

// recipientKeyFor returns a recipient key for alg with enc: an RSA or EC
// public key, or a symmetric key of the size alg (or, for dir, enc) needs.
func recipientKeyFor(t *testing.T, alg, enc string, rsaPub *rsa.PublicKey, ecPub *ecdsa.PublicKey) interface{} {
	t.Helper()
	switch {
	case strings.HasPrefix(alg, "RSA-"):
		return rsaPub
	case strings.HasPrefix(alg, "ECDH-ES"):
		return ecPub
	case alg == "dir":
		return randomBytes(t, map[string]int{"A128GCM": 16, "A192GCM": 24, "A256GCM": 32}[enc])
	default:
		return randomBytes(t, map[string]int{"A128": 16, "A192": 24, "A256": 32}[alg[:4]])
	}
}

// fipsGCMCombinations checks, under GODEBUG=fips140=only, that every
// ECDH-ES family algorithm with A*GCM content encrypts and decrypts, and
// that every other A*GCM combination this package offers is refused:
// neither Encrypt nor EncryptWithHeader issues a token, and a dir A*GCM
// token is not decrypted.
func fipsGCMCombinations(t *testing.T) {
	require.True(t, fips140.Enforced(), "must run under GODEBUG=fips140=only")
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("fips combination payload")

	for _, enc := range gcmEncs {
		for _, alg := range ecdhesAlgs {
			name := alg + "/" + enc
			require.False(t, fipsRefused(alg, enc), name)
			e, err := NewEncrypter(alg, enc, &ecPriv.PublicKey)
			require.NoError(t, err, name)
			for _, encrypt := range []func() (string, error){
				func() (string, error) { return e.Encrypt(plaintext) },
				func() (string, error) { return e.EncryptWithHeader(plaintext, map[string]interface{}{"kid": "k-1"}) },
			} {
				compact, err := encrypt()
				require.NoError(t, err, name)
				got, err := NewDecrypter().Decrypt(compact, ecPriv)
				require.NoError(t, err, name)
				require.Equal(t, plaintext, got, name)
			}
		}

		for _, alg := range gcmKeyAlgs {
			name := alg + "/" + enc
			require.True(t, fipsRefused(alg, enc), name)
			e, err := NewEncrypter(alg, enc, recipientKeyFor(t, alg, enc, &rsaPriv.PublicKey, &ecPriv.PublicKey))
			if err != nil {
				require.True(t, fipstest.IsRefusal(err, nil), "%s: NewEncrypter failed with %v, not the FIPS 140-only refusal", name, err)
				continue // refused when the encrypter is built
			}
			compact, err := e.Encrypt(plaintext)
			require.True(t, fipstest.IsRefusal(err, nil), "%s: Encrypt must be refused by FIPS 140-only, got %v", name, err)
			require.Empty(t, compact, name)
			compact, err = e.EncryptWithHeader(plaintext, map[string]interface{}{"kid": "k-1"})
			require.True(t, fipstest.IsRefusal(err, nil), "%s: EncryptWithHeader must be refused by FIPS 140-only, got %v", name, err)
			require.Empty(t, compact, name)
		}

		// A well-formed dir A*GCM token, sealed here with a FIPS-allowed
		// AEAD, is not decrypted: go-jose would open it with cipher.NewGCM.
		key := recipientKeyFor(t, "dir", enc, nil, nil).([]byte)
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"` + enc + `"}`))
		aead, err := newGCM(key)
		require.NoError(t, err)
		sealed := aead.Seal(nil, nil, plaintext, []byte(header))
		b64 := base64.RawURLEncoding.EncodeToString
		compact := strings.Join([]string{header, "", b64(sealed[:gcmNonceSize]),
			b64(sealed[gcmNonceSize : len(sealed)-gcmTagSize]), b64(sealed[len(sealed)-gcmTagSize:])}, ".")
		got, err := NewDecrypter().Decrypt(compact, key)
		// go-jose reports the refusal as "error in cryptographic
		// primitive", so the error text cannot show the refusal here.
		require.Error(t, err, "dir/%s: Decrypt must be refused", enc)
		require.Nil(t, got, "dir/%s", enc)
	}
}

// TestFIPSGCMCombinationsFIPS140Only: under GODEBUG=fips140=only only the
// ECDH-ES family encrypts with A*GCM content; every other A*GCM
// combination is refused.
func TestFIPSGCMCombinationsFIPS140Only(t *testing.T) {
	runFIPS140Only(t, fipsGCMCombinations)
}
