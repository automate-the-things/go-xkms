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
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	josecipher "github.com/go-jose/go-jose/v4/cipher"
	"github.com/stretchr/testify/require"
)

// craftECDHES seals plaintext for pub as an ECDH-ES AES-GCM compact JWE
// whose protected header is members plus alg, enc and epk, exactly as
// given. The key derivation uses apu and apv as passed, the content key is
// cek (wrapped for the key-wrap algorithms), so a test can issue a token
// that authenticates but carries a header or key this package's encrypter
// never writes.
func craftECDHES(t *testing.T, pub *ecdsa.PublicKey, alg jose.KeyAlgorithm, enc jose.ContentEncryption,
	members map[string]json.RawMessage, apu, apv, cek, plaintext []byte) string {
	t.Helper()
	recipient, err := pub.ECDH()
	require.NoError(t, err)
	ephemeral, err := ecdsa.GenerateKey(pub.Curve, rand.Reader)
	require.NoError(t, err)
	ephemeralECDH, err := ephemeral.ECDH()
	require.NoError(t, err)

	var encryptedKey []byte
	if alg == jose.ECDH_ES {
		cekSize, _ := gcmKeySize(enc)
		cek, err = deriveECDHES(string(enc), ephemeralECDH, recipient, apu, apv, cekSize)
		require.NoError(t, err)
	} else {
		kwSize, _ := ecdhesKeyWrapSize(alg)
		kek, err := deriveECDHES(string(alg), ephemeralECDH, recipient, apu, apv, kwSize)
		require.NoError(t, err)
		block, err := aes.NewCipher(kek)
		require.NoError(t, err)
		encryptedKey, err = josecipher.KeyWrap(block, cek)
		require.NoError(t, err)
	}

	epk, err := json.Marshal(jose.JSONWebKey{Key: &ephemeral.PublicKey})
	require.NoError(t, err)
	header := map[string]json.RawMessage{
		"alg": json.RawMessage(`"` + string(alg) + `"`),
		"enc": json.RawMessage(`"` + string(enc) + `"`),
		"epk": epk,
	}
	for k, v := range members {
		header[k] = v
	}
	headerJSON, err := json.Marshal(header)
	require.NoError(t, err)
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)

	aead, err := newGCM(cek)
	require.NoError(t, err)
	sealed := aead.Seal(nil, nil, plaintext, []byte(encodedHeader))
	b64 := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{encodedHeader, b64(encryptedKey),
		b64(sealed[:gcmNonceSize]), b64(sealed[gcmNonceSize : len(sealed)-gcmTagSize]),
		b64(sealed[len(sealed)-gcmTagSize:])}, ".")
}

// TestStringMemberRefusesNull: a JSON null is not a string member.
func TestStringMemberRefusesNull(t *testing.T) {
	members := map[string]json.RawMessage{
		"null":   json.RawMessage(`null`),
		"number": json.RawMessage(`1`),
		"empty":  json.RawMessage(`""`),
		"string": json.RawMessage(`"x"`),
	}
	for name, want := range map[string]bool{"null": false, "number": false, "missing": false, "empty": true, "string": true} {
		_, ok := stringMember(members, name)
		require.Equal(t, want, ok, name)
	}
}

// nullHeaderMembers checks that an authenticated ECDH-ES AES-GCM token
// whose protected header has a JSON null where a string is required (zip,
// apu, apv, alg, enc) is refused.
func nullHeaderMembers(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("null member payload")
	null := json.RawMessage(`null`)
	for _, alg := range []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A256KW} {
		// The same token without the null member decrypts.
		compact := craftECDHES(t, &priv.PublicKey, alg, jose.A256GCM, nil, nil, nil, randomBytes(t, 32), plaintext)
		got, err := NewDecrypter().Decrypt(compact, priv)
		require.NoError(t, err, alg)
		require.Equal(t, plaintext, got, alg)

		for _, name := range []string{"zip", "apu", "apv"} {
			compact := craftECDHES(t, &priv.PublicKey, alg, jose.A256GCM,
				map[string]json.RawMessage{name: null}, nil, nil, randomBytes(t, 32), plaintext)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.Error(t, err, "%s %s: null", alg, name)
			require.Nil(t, got, "%s %s: null", alg, name)
		}
		for _, name := range []string{"alg", "enc"} {
			compact := craftECDHES(t, &priv.PublicKey, alg, jose.A256GCM, nil, nil, nil, randomBytes(t, 32), plaintext)
			nulled := rewriteHeader(t, compact, func(h map[string]json.RawMessage) { h[name] = null })
			_, _, ok := parseECDHESGCM(nulled)
			require.False(t, ok, "%s %s: null", alg, name)
			got, err := NewDecrypter().Decrypt(nulled, priv)
			require.Error(t, err, "%s %s: null", alg, name)
			require.Nil(t, got, "%s %s: null", alg, name)
		}
	}
}

func TestECDHESNullHeaderMembersRefused(t *testing.T) {
	nullHeaderMembers(t)
}

func TestECDHESNullHeaderMembersRefusedFIPS140Only(t *testing.T) {
	runFIPS140Only(t, nullHeaderMembers)
}

// segmentFraming checks that the ECDH-ES AES-GCM decryption path refuses a
// token whose encrypted key, initialization vector, ciphertext or tag is
// missing, malformed, of the wrong length or altered, or which does not
// have five segments; no case panics or releases plaintext.
func segmentFraming(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("framing payload")
	otherP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherP384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	flip := func(s string) string {
		b := dec(s)
		b[len(b)-1] ^= 0x01
		return b64(b)
	}
	type mutation struct {
		name string
		edit func(parts []string) []string
	}
	set := func(i int, v func(string) string) func([]string) []string {
		return func(parts []string) []string { parts[i] = v(parts[i]); return parts }
	}
	common := []mutation{
		{"four segments", func(p []string) []string { return p[:4] }},
		{"six segments", func(p []string) []string { return append(p, "") }},
		{"iv missing", set(2, func(string) string { return "" })},
		{"iv 11 bytes", set(2, func(s string) string { return b64(dec(s)[:11]) })},
		{"iv 13 bytes", set(2, func(s string) string { return b64(append(dec(s), 0)) })},
		{"iv not base64url", set(2, func(string) string { return "!!!!" })},
		{"iv altered", set(2, flip)},
		{"ciphertext missing", set(3, func(string) string { return "" })},
		{"ciphertext truncated", set(3, func(s string) string { return b64(dec(s)[1:]) })},
		{"ciphertext not base64url", set(3, func(string) string { return "a+b/" })},
		{"ciphertext altered", set(3, flip)},
		{"tag missing", set(4, func(string) string { return "" })},
		{"tag 15 bytes", set(4, func(s string) string { return b64(dec(s)[:15]) })},
		{"tag 17 bytes", set(4, func(s string) string { return b64(append(dec(s), 0)) })},
		{"tag not base64url", set(4, func(string) string { return "!!" })},
		{"tag altered", set(4, flip)},
	}
	direct := append([]mutation{
		{"encrypted key present", set(1, func(string) string { return b64(randomBytes(t, 16)) })},
		{"encrypted key not base64url", set(1, func(string) string { return "!!" })},
	}, common...)
	wrapped := append([]mutation{
		{"encrypted key missing", set(1, func(string) string { return "" })},
		{"encrypted key one block short", set(1, func(s string) string { return b64(dec(s)[8:]) })},
		{"encrypted key not a block multiple", set(1, func(s string) string { return b64(dec(s)[1:]) })},
		{"encrypted key one block", set(1, func(s string) string { return b64(dec(s)[:8]) })},
		{"encrypted key extra block", set(1, func(s string) string { return b64(append(dec(s), make([]byte, 8)...)) })},
		{"encrypted key not base64url", set(1, func(string) string { return "!!" })},
		{"encrypted key altered", set(1, flip)},
	}, common...)

	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err)
			compact, err := e.Encrypt(plaintext)
			require.NoError(t, err)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err)
			require.Equal(t, plaintext, got)

			// Another recipient's key, on the same or another curve, does
			// not decrypt the token.
			for _, other := range []*ecdsa.PrivateKey{otherP256, otherP384} {
				name := alg + "/" + enc + ": wrong recipient " + other.Curve.Params().Name
				require.NotPanics(t, func() { got, err = NewDecrypter().Decrypt(compact, other) }, name)
				require.Error(t, err, name)
				require.Nil(t, got, name)
			}

			cases := wrapped
			if alg == "ECDH-ES" {
				cases = direct
			}
			for _, m := range cases {
				name := alg + "/" + enc + ": " + m.name
				mutated := strings.Join(m.edit(strings.Split(compact, ".")), ".")
				require.NotPanics(t, func() { got, err = NewDecrypter().Decrypt(mutated, priv) }, name)
				require.Error(t, err, name)
				require.Nil(t, got, name)
			}
		}
	}

	// A wrapped content key of the wrong size for enc is refused even
	// though it unwraps and the content authenticates under it.
	for _, tc := range []struct {
		alg jose.KeyAlgorithm
		enc jose.ContentEncryption
		cek int
	}{
		{jose.ECDH_ES_A128KW, jose.A256GCM, 16},
		{jose.ECDH_ES_A256KW, jose.A128GCM, 32},
		{jose.ECDH_ES_A192KW, jose.A192GCM, 16},
	} {
		compact := craftECDHES(t, &priv.PublicKey, tc.alg, tc.enc, nil, nil, nil, randomBytes(t, tc.cek), plaintext)
		got, err := NewDecrypter().Decrypt(compact, priv)
		require.Error(t, err, "%s/%s cek %d", tc.alg, tc.enc, tc.cek)
		require.Nil(t, got, "%s/%s cek %d", tc.alg, tc.enc, tc.cek)
	}
}

func TestECDHESSegmentFraming(t *testing.T) {
	segmentFraming(t)
}

func TestECDHESSegmentFramingFIPS140Only(t *testing.T) {
	runFIPS140Only(t, segmentFraming)
}
