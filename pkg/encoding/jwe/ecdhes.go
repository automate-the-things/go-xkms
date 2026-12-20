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
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/go-jose/go-jose/v4"
	josecipher "github.com/go-jose/go-jose/v4/cipher"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// ECDH-ES with AES-GCM content encryption is built here rather than in
// go-jose (go-xkms #2939, go-quicbaas #3059). go-jose seals A*GCM content
// through cipher.NewGCM with a nonce it draws itself, which Go refuses under
// GODEBUG=fips140=only ("GCM with arbitrary IVs"). This path seals with
// cipher.NewGCMWithRandomNonce, whose output is the 96-bit nonce, the
// ciphertext and the 128-bit tag: exactly the JWE IV, ciphertext and
// authentication tag of RFC 7516 §5.1, so the compact serialization is the
// one go-jose produces and accepts. Key agreement uses crypto/ecdh and the
// RFC 7518 §4.6.2 Concat KDF (SHA-256); the +A*KW variants wrap the CEK with
// RFC 3394 AES Key Wrap. There is one path in every mode: no FIPS-only branch.

const (
	gcmNonceSize = 12
	gcmTagSize   = 16

	// zipDeflate is the RFC 7516 §4.1.3 "zip" value for raw DEFLATE.
	zipDeflate = "DEF"
	// inflateMinLimit and inflateRatio bound the inflated size of a zip=DEF
	// payload: the larger of 250 kB and ten times its compressed size.
	inflateMinLimit = 250_000
	inflateRatio    = 10
)

// gcmKeySize returns the CEK size of a JWE AES-GCM content encryption.
func gcmKeySize(enc jose.ContentEncryption) (int, bool) {
	switch enc {
	case jose.A128GCM:
		return 16, true
	case jose.A192GCM:
		return 24, true
	case jose.A256GCM:
		return 32, true
	default:
		return 0, false
	}
}

// ecdhesKeyWrapSize returns the KEK size of an ECDH-ES+A*KW algorithm, 0
// for direct ECDH-ES, and false for any other key-management algorithm.
func ecdhesKeyWrapSize(alg jose.KeyAlgorithm) (int, bool) {
	switch alg {
	case jose.ECDH_ES:
		return 0, true
	case jose.ECDH_ES_A128KW:
		return 16, true
	case jose.ECDH_ES_A192KW:
		return 24, true
	case jose.ECDH_ES_A256KW:
		return 32, true
	default:
		return 0, false
	}
}

// isECDHESGCM reports whether alg/enc is served by this file's path.
func isECDHESGCM(alg jose.KeyAlgorithm, enc jose.ContentEncryption) bool {
	_, okAlg := ecdhesKeyWrapSize(alg)
	_, okEnc := gcmKeySize(enc)
	return okAlg && okEnc
}

func lengthPrefixed(data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(out, uint32(len(data)))
	copy(out[4:], data)
	return out
}

// deriveECDHES runs ECDH and the RFC 7518 §4.6.2 Concat KDF. algID is the
// "enc" value for direct ECDH-ES and the "alg" value for ECDH-ES+A*KW.
func deriveECDHES(algID string, priv *ecdh.PrivateKey, pub *ecdh.PublicKey, apu, apv []byte, size int) ([]byte, error) {
	z, err := priv.ECDH(pub)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "ECDH key agreement failed", Err: err}
	}
	supPubInfo := make([]byte, 4)
	binary.BigEndian.PutUint32(supPubInfo, uint32(size)*8)
	kdf := josecipher.NewConcatKDF(crypto.SHA256, z, lengthPrefixed([]byte(algID)),
		lengthPrefixed(apu), lengthPrefixed(apv), supPubInfo, []byte{})
	key := make([]byte, size)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, &errs.Wrapped{Msg: "concat KDF failed", Err: err}
	}
	return key, nil
}

// newGCM returns an AES-GCM AEAD that draws its own 96-bit nonce and
// prefixes it to the ciphertext; FIPS 140-only mode allows it.
func newGCM(cek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create AES cipher", Err: err}
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create AES-GCM", Err: err}
	}
	return aead, nil
}

// headerPartyInfo returns the decoded value of the agreement-party member
// name ("apu" or "apv") of a header to be issued, nil when it is absent. The
// value must be a base64url string (RFC 7518 §4.6.1.2, §4.6.1.3).
func headerPartyInfo(header map[string]interface{}, name string) ([]byte, error) {
	v, ok := header[name]
	if !ok {
		return nil, nil
	}
	str, ok := v.(string)
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("%s header must be a base64url string, got %T", name, v)}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(str)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("invalid %s header", name), Err: err}
	}
	return decoded, nil
}

// distinctPartyInfo enforces RFC 7518 §4.6.2: when apu and apv are both
// used their values must be distinct. Omitting either or both stays
// allowed.
func distinctPartyInfo(apu, apv []byte, apuSet, apvSet bool) error {
	if apuSet && apvSet && bytes.Equal(apu, apv) {
		return &errs.Message{Msg: "apu and apv headers must have distinct values (RFC 7518 section 4.6.2)"}
	}
	return nil
}

// encryptECDHES encrypts plaintext to a compact JWE for an ECDH-ES family
// algorithm with AES-GCM content encryption. header carries extra protected
// header parameters (kid among them); alg, enc and epk are always set here.
func encryptECDHES(pub *ecdsa.PublicKey, alg jose.KeyAlgorithm, enc jose.ContentEncryption, header map[string]interface{}, plaintext []byte) (string, error) {
	kwSize, _ := ecdhesKeyWrapSize(alg)
	cekSize, _ := gcmKeySize(enc)

	recipient, err := pub.ECDH()
	if err != nil {
		return "", &errs.Wrapped{Msg: "unsupported recipient key for ECDH-ES", Err: err}
	}
	ephemeral, err := ecdsa.GenerateKey(pub.Curve, rand.Reader)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to generate ephemeral key", Err: err}
	}
	ephemeralECDH, err := ephemeral.ECDH()
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to convert ephemeral key", Err: err}
	}
	apu, err := headerPartyInfo(header, "apu")
	if err != nil {
		return "", err
	}
	apv, err := headerPartyInfo(header, "apv")
	if err != nil {
		return "", err
	}
	_, apuSet := header["apu"]
	_, apvSet := header["apv"]
	if err := distinctPartyInfo(apu, apv, apuSet, apvSet); err != nil {
		return "", err
	}

	var cek, encryptedKey []byte
	if alg == jose.ECDH_ES {
		cek, err = deriveECDHES(string(enc), ephemeralECDH, recipient, apu, apv, cekSize)
		if err != nil {
			return "", err
		}
	} else {
		var kek []byte
		if kek, err = deriveECDHES(string(alg), ephemeralECDH, recipient, apu, apv, kwSize); err != nil {
			return "", err
		}
		cek = make([]byte, cekSize)
		if _, err = rand.Read(cek); err != nil {
			return "", &errs.Wrapped{Msg: "failed to generate content encryption key", Err: err}
		}
		var block cipher.Block
		if block, err = aes.NewCipher(kek); err != nil {
			return "", &errs.Wrapped{Msg: "failed to create key wrap cipher", Err: err}
		}
		if encryptedKey, err = josecipher.KeyWrap(block, cek); err != nil {
			return "", &errs.Wrapped{Msg: "failed to wrap content encryption key", Err: err}
		}
	}

	epk, err := json.Marshal(jose.JSONWebKey{Key: &ephemeral.PublicKey})
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to encode ephemeral public key", Err: err}
	}
	protected := make(map[string]interface{}, len(header)+3)
	for k, v := range header {
		protected[k] = v
	}
	protected["alg"] = string(alg)
	protected["enc"] = string(enc)
	protected["epk"] = json.RawMessage(epk)
	headerJSON, err := json.Marshal(protected)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to encode JWE header", Err: err}
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)

	aead, err := newGCM(cek)
	if err != nil {
		return "", err
	}
	sealed := aead.Seal(nil, nil, plaintext, []byte(encodedHeader))
	iv := sealed[:gcmNonceSize]
	ciphertext := sealed[gcmNonceSize : len(sealed)-gcmTagSize]
	tag := sealed[len(sealed)-gcmTagSize:]

	b64 := base64.RawURLEncoding.EncodeToString
	return strings.Join([]string{encodedHeader, b64(encryptedKey), b64(iv), b64(ciphertext), b64(tag)}, "."), nil
}

// ecdhesHeader is the part of a JWE protected header this path reads, taken
// from the members whose names match exactly.
type ecdhesHeader struct {
	Alg jose.KeyAlgorithm
	Enc jose.ContentEncryption
	Zip string
	Epk json.RawMessage
	Apu json.RawMessage
	Apv json.RawMessage
}

// protectedMembers splits a compact JWE and decodes its protected header
// into members keyed by their exact names (RFC 7515 §4: names are
// case-sensitive). ok is false unless compact has five segments and the
// header is a JSON object.
func protectedMembers(compact string) ([]string, map[string]json.RawMessage, bool) {
	parts := strings.Split(compact, ".")
	if len(parts) != 5 {
		return nil, nil, false
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, false
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(headerJSON, &members); err != nil || members == nil {
		return nil, nil, false
	}
	return parts, members, true
}

// stringMember returns the header member name when it is present and a
// JSON string (not null).
func stringMember(members map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := members[name]
	if !ok {
		return "", false
	}
	// A JSON null decodes into a *string as nil, into a string as "".
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return "", false
	}
	return *value, true
}

// ecdhesGCMHeader reports whether protected header members are ones
// decryptECDHES handles: ECDH-ES family alg, AES-GCM enc and no critical
// extensions. Anything else is left to go-jose.
func ecdhesGCMHeader(members map[string]json.RawMessage) (*ecdhesHeader, bool) {
	alg, okAlg := stringMember(members, "alg")
	enc, okEnc := stringMember(members, "enc")
	if !okAlg || !okEnc || !isECDHESGCM(jose.KeyAlgorithm(alg), jose.ContentEncryption(enc)) {
		return nil, false
	}
	if _, crit := members["crit"]; crit {
		return nil, false
	}
	zip := ""
	if raw, hasZip := members["zip"]; hasZip {
		// decryptECDHES refuses any value but "DEF", a non-string one too.
		var ok bool
		if zip, ok = stringMember(members, "zip"); !ok {
			zip = string(raw)
		}
	}
	return &ecdhesHeader{
		Alg: jose.KeyAlgorithm(alg),
		Enc: jose.ContentEncryption(enc),
		Zip: zip,
		Epk: members["epk"],
		Apu: members["apu"],
		Apv: members["apv"],
	}, true
}

// parseECDHESGCM reports whether a compact JWE is one decryptECDHES
// handles (see ecdhesGCMHeader).
func parseECDHESGCM(compact string) ([]string, *ecdhesHeader, bool) {
	parts, members, ok := protectedMembers(compact)
	if !ok {
		return nil, nil, false
	}
	h, ok := ecdhesGCMHeader(members)
	if !ok {
		return nil, nil, false
	}
	return parts, h, true
}

// protectedPartyInfo decodes the agreement-party member name of a received
// protected header, nil when it is absent.
func protectedPartyInfo(raw json.RawMessage, name string) ([]byte, error) {
	if raw == nil {
		return nil, nil
	}
	var str *string
	if err := json.Unmarshal(raw, &str); err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("invalid %s header", name), Err: err}
	}
	if str == nil {
		return nil, &errs.Message{Msg: fmt.Sprintf("invalid %s header: null", name)}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(*str)
	if err != nil {
		return nil, &errs.Wrapped{Msg: fmt.Sprintf("invalid %s header", name), Err: err}
	}
	return decoded, nil
}

// inflateBounded inflates an authenticated zip=DEF payload (RFC 1951),
// refusing output past max(inflateMinLimit, inflateRatio*len(compressed)).
func inflateBounded(compressed []byte) ([]byte, error) {
	limit := max(int64(inflateMinLimit), inflateRatio*int64(len(compressed)))
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = reader.Close() }()
	out, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to inflate JWE payload", Err: err}
	}
	if int64(len(out)) > limit {
		return nil, &errs.Message{Msg: fmt.Sprintf("inflated JWE payload exceeds %d bytes", limit)}
	}
	return out, nil
}

// decryptECDHES decrypts a compact JWE parsed by parseECDHESGCM.
func decryptECDHES(parts []string, h *ecdhesHeader, priv *ecdsa.PrivateKey) ([]byte, error) {
	kwSize, _ := ecdhesKeyWrapSize(h.Alg)
	cekSize, _ := gcmKeySize(h.Enc)

	if h.Zip != "" && h.Zip != zipDeflate {
		return nil, &errs.Message{Msg: fmt.Sprintf("unsupported JWE compression %q", h.Zip)}
	}
	if len(h.Epk) == 0 {
		return nil, &errs.Message{Msg: "missing epk header"}
	}
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(h.Epk, &jwk); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid epk header", Err: err}
	}
	epk, ok := jwk.Key.(*ecdsa.PublicKey)
	if !ok || epk == nil {
		return nil, &errs.Message{Msg: "invalid epk header"}
	}
	ephemeral, err := epk.ECDH()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "invalid epk header", Err: err}
	}
	recipient, err := priv.ECDH()
	if err != nil {
		return nil, &errs.Wrapped{Msg: "unsupported private key for ECDH-ES", Err: err}
	}
	apu, err := protectedPartyInfo(h.Apu, "apu")
	if err != nil {
		return nil, err
	}
	apv, err := protectedPartyInfo(h.Apv, "apv")
	if err != nil {
		return nil, err
	}
	if err := distinctPartyInfo(apu, apv, h.Apu != nil, h.Apv != nil); err != nil {
		return nil, err
	}

	decode := base64.RawURLEncoding.DecodeString
	encryptedKey, err := decode(parts[1])
	if err != nil {
		return nil, &errs.Wrapped{Msg: "invalid JWE encrypted key", Err: err}
	}

	var cek []byte
	if h.Alg == jose.ECDH_ES {
		if len(encryptedKey) != 0 {
			return nil, &errs.Message{Msg: "ECDH-ES JWE must not carry an encrypted key"}
		}
		if cek, err = deriveECDHES(string(h.Enc), recipient, ephemeral, apu, apv, cekSize); err != nil {
			return nil, err
		}
	} else {
		var kek []byte
		if kek, err = deriveECDHES(string(h.Alg), recipient, ephemeral, apu, apv, kwSize); err != nil {
			return nil, err
		}
		var block cipher.Block
		if block, err = aes.NewCipher(kek); err != nil {
			return nil, &errs.Wrapped{Msg: "failed to create key wrap cipher", Err: err}
		}
		if cek, err = josecipher.KeyUnwrap(block, encryptedKey); err != nil {
			return nil, &errs.Wrapped{Msg: "failed to unwrap content encryption key", Err: err}
		}
		if len(cek) != cekSize {
			return nil, &errs.Message{Msg: fmt.Sprintf("content encryption key is %d bytes, %s needs %d", len(cek), h.Enc, cekSize)}
		}
	}

	iv, err := decode(parts[2])
	if err != nil || len(iv) != gcmNonceSize {
		return nil, &errs.Message{Msg: "invalid JWE initialization vector"}
	}
	ciphertext, err := decode(parts[3])
	if err != nil {
		return nil, &errs.Wrapped{Msg: "invalid JWE ciphertext", Err: err}
	}
	tag, err := decode(parts[4])
	if err != nil || len(tag) != gcmTagSize {
		return nil, &errs.Message{Msg: "invalid JWE authentication tag"}
	}

	aead, err := newGCM(cek)
	if err != nil {
		return nil, err
	}
	sealed := make([]byte, 0, len(iv)+len(ciphertext)+len(tag))
	sealed = append(append(append(sealed, iv...), ciphertext...), tag...)
	plaintext, err := aead.Open(nil, nil, sealed, []byte(parts[0]))
	if err != nil {
		return nil, &errs.Wrapped{Msg: "decryption failed", Err: err}
	}
	if h.Zip == zipDeflate {
		return inflateBounded(plaintext)
	}
	return plaintext, nil
}
