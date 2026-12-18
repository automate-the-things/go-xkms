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
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"
)

// runFIPS140Only runs body in a process under GODEBUG=fips140=only: in this
// process when it already runs so, else in a re-executed test binary that
// runs only the calling top-level test.
func runFIPS140Only(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if fips140.Enforced() {
		body(t)
		return
	}
	if os.Getenv(fipsOnlyChildEnv) == "1" {
		t.Fatal("child process is not running under GODEBUG=fips140=only")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1")
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only", fipsOnlyChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s under GODEBUG=fips140=only failed:\n%s", t.Name(), out)
}

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// partyInfoRoundTrip encrypts with apu and apv in the protected header and
// decrypts with this package, for every ECDH-ES algorithm and GCM enc.
func partyInfoRoundTrip(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("party info payload")
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{
				"kid": "k-1", "apu": b64url("Alice"), "apv": b64url("Bob"),
			})
			require.NoError(t, err, name)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

// TestECDHESPartyInfoFIPS140Only: the apu and apv written to the protected
// header are the ones the Concat KDF uses on encryption.
func TestECDHESPartyInfoFIPS140Only(t *testing.T) {
	runFIPS140Only(t, partyInfoRoundTrip)
}


// samePartyInfo checks that apu and apv must differ when both are present
// (RFC 7518 §4.6.2): EncryptWithHeader issues no token with equal values and
// Decrypt refuses an authenticated token carrying them, while omitting
// either or both stays allowed.
func samePartyInfo(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("party info payload")
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			for _, same := range []string{b64url("Alice"), ""} {
				compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{"apu": same, "apv": same})
				require.Error(t, err, "%s: apu == apv == %q must be refused", name, same)
				require.Empty(t, compact, name)
			}
			for _, header := range []map[string]interface{}{
				{"apu": b64url("Alice")}, {"apv": b64url("Alice")}, {"apu": "", "apv": b64url("Bob")}, {},
			} {
				compact, err := e.EncryptWithHeader(plaintext, header)
				require.NoError(t, err, "%s: %v", name, header)
				got, err := NewDecrypter().Decrypt(compact, priv)
				require.NoError(t, err, "%s: %v", name, header)
				require.Equal(t, plaintext, got, name)
			}

			kalg, kenc := jose.KeyAlgorithm(alg), jose.ContentEncryption(enc)
			cekSize, _ := gcmKeySize(kenc)
			for _, same := range []string{"Alice", ""} {
				members := map[string]json.RawMessage{
					"apu": json.RawMessage(`"` + b64url(same) + `"`),
					"apv": json.RawMessage(`"` + b64url(same) + `"`),
				}
				compact := craftECDHES(t, &priv.PublicKey, kalg, kenc, members, []byte(same), []byte(same), randomBytes(t, cekSize), plaintext)
				got, err := NewDecrypter().Decrypt(compact, priv)
				require.Error(t, err, "%s: a token with apu == apv == %q must be refused", name, same)
				require.Nil(t, got, name)
			}
		}
	}
}

func TestECDHESSamePartyInfoRefused(t *testing.T) {
	samePartyInfo(t)
}

func TestECDHESSamePartyInfoRefusedFIPS140Only(t *testing.T) {
	runFIPS140Only(t, samePartyInfo)
}

func TestECDHESPartyInfo(t *testing.T) {
	partyInfoRoundTrip(t)
}

// TestECDHESPartyInfoInteropWithGoJose: go-jose derives the key from the
// advertised apu and apv, so it opens what this package seals with them.
func TestECDHESPartyInfoInteropWithGoJose(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("go-jose content encryption uses cipher.NewGCM, refused under GODEBUG=fips140=only")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("interop party info")
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{
				"apu": b64url("Alice"), "apv": b64url("Bob"),
			})
			require.NoError(t, err, name)
			parsed, err := jose.ParseEncryptedCompact(compact,
				[]jose.KeyAlgorithm{jose.KeyAlgorithm(alg)},
				[]jose.ContentEncryption{jose.ContentEncryption(enc)})
			require.NoError(t, err, name)
			got, err := parsed.Decrypt(priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

// TestECDHESPartyInfoRefusesMalformed: an apu or apv that is not a
// base64url string is refused before any token is issued.
func TestECDHESPartyInfoRefusesMalformed(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	e, err := NewEncrypter("ECDH-ES", "A256GCM", &priv.PublicKey)
	require.NoError(t, err)
	for _, header := range []map[string]interface{}{
		{"apu": "not base64url!"},
		{"apv": "a+b/"},
		{"apu": 42},
		{"apv": []byte("Bob")},
	} {
		compact, err := e.EncryptWithHeader([]byte("x"), header)
		require.Error(t, err, "%v", header)
		require.Empty(t, compact, "%v", header)
	}
}

// rewriteHeader returns compact with its protected header replaced by the
// JSON object edit makes of it; the other four segments are unchanged.
func rewriteHeader(t *testing.T, compact string, edit func(map[string]json.RawMessage)) string {
	t.Helper()
	parts := strings.Split(compact, ".")
	require.Len(t, parts, 5)
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var h map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &h))
	edit(h)
	raw, err = json.Marshal(h)
	require.NoError(t, err)
	parts[0] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

func renameMember(h map[string]json.RawMessage, from, to string) {
	h[to] = h[from]
	delete(h, from)
}

// headerCaseSensitive checks that protected header member names match
// exactly (RFC 7515 §4, RFC 7516 §4).
func headerCaseSensitive(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("case payload")
	e, err := NewEncrypter("ECDH-ES", "A256GCM", &priv.PublicKey)
	require.NoError(t, err)
	compact, err := e.Encrypt(plaintext)
	require.NoError(t, err)

	// A header without the lowercase alg or enc member is not this path's.
	for _, variant := range []func(map[string]json.RawMessage){
		func(h map[string]json.RawMessage) { renameMember(h, "alg", "ALG") },
		func(h map[string]json.RawMessage) { renameMember(h, "enc", "Enc") },
	} {
		variantCompact := rewriteHeader(t, compact, variant)
		_, _, ok := parseECDHESGCM(variantCompact)
		require.False(t, ok)
		got, err := NewDecrypter().Decrypt(variantCompact, priv)
		require.Error(t, err)
		require.Nil(t, got)
	}
	missingEpk := rewriteHeader(t, compact, func(h map[string]json.RawMessage) { renameMember(h, "epk", "EPK") })
	got, err := NewDecrypter().Decrypt(missingEpk, priv)
	require.Error(t, err)
	require.Nil(t, got)

	// Case-variant extensions are not apu or apv: they take no part in the
	// key derivation on either side.
	for _, ext := range []map[string]interface{}{
		{"APU": b64url("Mallory")},
		{"Apv": b64url("Mallory")},
		{"kid": "k-1", "APU": b64url("Mallory"), "aPv": b64url("Mallory")},
	} {
		for _, alg := range []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW} {
			compact, err := encryptECDHES(&priv.PublicKey, alg, jose.A256GCM, ext, plaintext)
			require.NoError(t, err)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, "%s %v", alg, ext)
			require.Equal(t, plaintext, got)
		}
	}
}

func TestECDHESHeaderNamesCaseSensitive(t *testing.T) {
	headerCaseSensitive(t)
}

func TestECDHESHeaderNamesCaseSensitiveFIPS140Only(t *testing.T) {
	runFIPS140Only(t, headerCaseSensitive)
}

func deflate(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	require.NoError(t, err)
	_, err = w.Write(data)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

// compressedTokens checks zip=DEF tokens: they decrypt, an unknown zip or a
// critical extension is refused, and inflation is bounded.
func compressedTokens(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := bytes.Repeat([]byte("compressible key material "), 64)
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			compact, err := encryptECDHES(&priv.PublicKey, jose.KeyAlgorithm(alg), jose.ContentEncryption(enc),
				map[string]interface{}{"zip": "DEF", "kid": "k-1"}, deflate(t, plaintext))
			require.NoError(t, err, name)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}

	refused := []map[string]interface{}{
		{"zip": "XYZ"},
		{"zip": 1},
		{"crit": []string{"exp"}, "exp": 1},
		{"zip": "DEF", "crit": []string{"exp"}, "exp": 1},
	}
	for _, header := range refused {
		compact, err := encryptECDHES(&priv.PublicKey, jose.ECDH_ES, jose.A256GCM, header, deflate(t, plaintext))
		require.NoError(t, err)
		got, err := NewDecrypter().Decrypt(compact, priv)
		require.Error(t, err, "%v", header)
		require.Nil(t, got, "%v", header)
	}

	// 8 MiB of zeros deflates to a few KiB: past the inflation bound.
	bomb := deflate(t, make([]byte, 8<<20))
	compact, err := encryptECDHES(&priv.PublicKey, jose.ECDH_ES_A256KW, jose.A256GCM,
		map[string]interface{}{"zip": "DEF"}, bomb)
	require.NoError(t, err)
	got, err := NewDecrypter().Decrypt(compact, priv)
	require.Error(t, err)
	require.Nil(t, got)

	// Not a DEFLATE stream.
	compact, err = encryptECDHES(&priv.PublicKey, jose.ECDH_ES, jose.A128GCM,
		map[string]interface{}{"zip": "DEF"}, []byte{0xff, 0xff, 0xff, 0xff})
	require.NoError(t, err)
	got, err = NewDecrypter().Decrypt(compact, priv)
	require.Error(t, err)
	require.Nil(t, got)
}

func TestECDHESCompressed(t *testing.T) {
	compressedTokens(t)
}

// TestECDHESCompressedFIPS140Only: zip=DEF ECDH-ES AES-GCM tokens decrypt
// under GODEBUG=fips140=only.
func TestECDHESCompressedFIPS140Only(t *testing.T) {
	runFIPS140Only(t, compressedTokens)
}

// TestECDHESCompressedInteropWithGoJose: what go-jose seals with zip=DEF
// this package opens.
func TestECDHESCompressedInteropWithGoJose(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("go-jose content encryption uses cipher.NewGCM, refused under GODEBUG=fips140=only")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	plaintext := bytes.Repeat([]byte("interop compressed "), 50)
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			theirs, err := jose.NewEncrypter(jose.ContentEncryption(enc),
				jose.Recipient{Algorithm: jose.KeyAlgorithm(alg), Key: &priv.PublicKey},
				&jose.EncrypterOptions{Compression: jose.DEFLATE})
			require.NoError(t, err, name)
			obj, err := theirs.Encrypt(plaintext)
			require.NoError(t, err, name)
			compact, err := obj.CompactSerialize()
			require.NoError(t, err, name)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

// tamperedProtectedHeader checks that the protected segment, exactly as
// written, is the AAD: a changed kid or a re-encoding of the same header
// JSON fails authentication and releases no plaintext.
func tamperedProtectedHeader(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := []byte("tamper payload")
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, alg := range ecdhesAlgs {
		e, err := NewEncrypter(alg, "A256GCM", &priv.PublicKey)
		require.NoError(t, err)
		reencoded := false
		for _, kid := range []string{"k-1", "k-12", "k-123"} {
			compact, err := e.EncryptWithHeader(plaintext, map[string]interface{}{"kid": kid})
			require.NoError(t, err)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, alg)
			require.Equal(t, plaintext, got, alg)

			changed := rewriteHeader(t, compact, func(h map[string]json.RawMessage) {
				h["kid"] = json.RawMessage(`"k-other"`)
			})
			got, err = NewDecrypter().Decrypt(changed, priv)
			require.Error(t, err, alg)
			require.Nil(t, got, alg)

			// Flip a padding bit of the last base64url character: the
			// decoded header is the same, the segment is not.
			parts := strings.Split(compact, ".")
			if len(parts[0])%4 == 0 {
				continue
			}
			last := parts[0][len(parts[0])-1]
			idx := strings.IndexByte(alphabet, last)
			require.GreaterOrEqual(t, idx, 0)
			parts[0] = parts[0][:len(parts[0])-1] + string(alphabet[idx^1])
			original, err := base64.RawURLEncoding.DecodeString(strings.Split(compact, ".")[0])
			require.NoError(t, err)
			decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
			require.NoError(t, err)
			require.Equal(t, original, decoded)
			got, err = NewDecrypter().Decrypt(strings.Join(parts, "."), priv)
			require.Error(t, err, alg)
			require.Nil(t, got, alg)
			reencoded = true
		}
		require.True(t, reencoded, alg)
	}
}

func TestECDHESTamperedProtectedHeader(t *testing.T) {
	tamperedProtectedHeader(t)
}

func TestECDHESTamperedProtectedHeaderFIPS140Only(t *testing.T) {
	runFIPS140Only(t, tamperedProtectedHeader)
}

// registeredHeaderRefusal checks that an ECDH-ES AES-GCM token whose
// protected header carries a malformed registered member (kid, nonce,
// jwk, x5c) is refused as go-jose refuses it on every other path, even
// though the header authenticates.
func registeredHeaderRefusal(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privateJWK, err := json.Marshal(jose.JSONWebKey{Key: other})
	require.NoError(t, err)
	plaintext := []byte("registered header payload")
	for _, header := range []map[string]interface{}{
		{"kid": 42},
		{"nonce": 7},
		{"jwk": json.RawMessage(privateJWK)},
		{"jwk": "not a key"},
		{"x5c": []string{"bm90IGEgY2VydGlmaWNhdGU"}},
		{"x5c": "not a list"},
	} {
		for _, alg := range []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A256KW} {
			compact, err := encryptECDHES(&priv.PublicKey, alg, jose.A256GCM, header, plaintext)
			require.NoError(t, err)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.Error(t, err, "%s %v", alg, header)
			require.Nil(t, got, "%s %v", alg, header)
		}
	}
}

func TestECDHESRegisteredHeaderRefused(t *testing.T) {
	registeredHeaderRefusal(t)
}

func TestECDHESRegisteredHeaderRefusedFIPS140Only(t *testing.T) {
	runFIPS140Only(t, registeredHeaderRefusal)
}

// precompressedTokens: on the ECDH-ES AES-GCM path EncryptWithHeader seals a
// caller-compressed payload as given and keeps the caller's "zip" member,
// as the go-jose path did before; the token decrypts to the inflated
// payload, through go-jose too where go-jose may run.
func precompressedTokens(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	plaintext := bytes.Repeat([]byte("precompressed key material "), 64)
	for _, alg := range ecdhesAlgs {
		for _, enc := range gcmEncs {
			name := alg + "/" + enc
			e, err := NewEncrypter(alg, enc, &priv.PublicKey)
			require.NoError(t, err, name)
			compact, err := e.EncryptWithHeader(deflate(t, plaintext),
				map[string]interface{}{"zip": "DEF", "kid": "k-1"})
			require.NoError(t, err, name)
			_, members, ok := protectedMembers(compact)
			require.True(t, ok, name)
			zip, ok := stringMember(members, "zip")
			require.True(t, ok, name)
			require.Equal(t, "DEF", zip, name)
			got, err := NewDecrypter().Decrypt(compact, priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
			if fips140.Enforced() {
				continue
			}
			obj, err := jose.ParseEncryptedCompact(compact,
				[]jose.KeyAlgorithm{jose.KeyAlgorithm(alg)}, []jose.ContentEncryption{jose.ContentEncryption(enc)})
			require.NoError(t, err, name)
			got, err = obj.Decrypt(priv)
			require.NoError(t, err, name)
			require.Equal(t, plaintext, got, name)
		}
	}
}

func TestEncryptWithHeaderPrecompressed(t *testing.T) {
	precompressedTokens(t)
}

func TestEncryptWithHeaderPrecompressedFIPS140Only(t *testing.T) {
	runFIPS140Only(t, precompressedTokens)
}

// TestEncryptWithHeaderZipOutsideECDHESGCM: outside ECDH-ES AES-GCM every
// combination passes a zip member to
// go-jose as before.
func TestEncryptWithHeaderZipOutsideECDHESGCM(t *testing.T) {
	if fips140.Enforced() {
		t.Skip("go-jose key management is refused under GODEBUG=fips140=only for some of these combinations")
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, tc := range []struct {
		alg, enc string
		key      interface{}
	}{
		{"ECDH-ES", "A256CBC-HS512", &ecPriv.PublicKey},
		{"ECDH-ES+A128KW", "A128CBC-HS256", &ecPriv.PublicKey},
		{"A256KW", "A256GCM", randomBytes(t, 32)},
		{"dir", "A128GCM", randomBytes(t, 16)},
	} {
		name := tc.alg + "/" + tc.enc
		e, err := NewEncrypter(tc.alg, tc.enc, tc.key)
		require.NoError(t, err, name)
		compact, err := e.EncryptWithHeader([]byte("payload"), map[string]interface{}{"zip": "DEF", "kid": "k-1"})
		require.NoError(t, err, name)
		_, members, ok := protectedMembers(compact)
		require.True(t, ok, name)
		zip, ok := stringMember(members, "zip")
		require.True(t, ok, name)
		require.Equal(t, "DEF", zip, name)
	}
}
