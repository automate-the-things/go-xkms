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

package placement

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const testKeyID = "gcp-key-1"

var (
	testNow   = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	testNonce = []byte("0123456789abcdef0123456789abcdef")
)

func newRSAKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// keySetJSON is the JSON Web Key Set of jwks.
func keySetJSON(t *testing.T, jwks ...jose.JSONWebKey) []byte {
	t.Helper()
	out, err := json.Marshal(jose.JSONWebKeySet{Keys: jwks})
	if err != nil {
		t.Fatalf("marshal key set: %v", err)
	}
	return out
}

// rs256JWK is key's public half as Google publishes it.
func rs256JWK(id string, key *rsa.PrivateKey) jose.JSONWebKey {
	return jose.JSONWebKey{Key: key.Public(), KeyID: id, Algorithm: "RS256", Use: "sig"}
}

// gcpKeys is a cache that holds key as Google's, valid for an hour.
func gcpKeys(t *testing.T, key *rsa.PrivateKey) *Keys {
	t.Helper()
	keys := NewKeys()
	if err := keys.Put(ProviderGCP, keySetJSON(t, rs256JWK(testKeyID, key)), testNow.Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return keys
}

// gcpPayload is a full-format token's payload, in the shape Google documents.
func gcpPayload() map[string]any {
	return map[string]any{
		"iss": "https://accounts.google.com",
		"iat": testNow.Unix(),
		"exp": testNow.Add(time.Hour).Unix(),
		"aud": "xkms-placement:" + base64.RawURLEncoding.EncodeToString(testNonce),
		"sub": "100000000000000000001",
		"google": map[string]any{"compute_engine": map[string]any{
			"project_id": "example", "project_number": 1, "zone": "us-west1-a",
			"instance_id": "1", "instance_name": "example",
		}},
	}
}

func marshalPayload(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return out
}

// signToken signs payload as a compact JWS under alg, naming key id.
func signToken(t *testing.T, alg jose.SignatureAlgorithm, id string, key any, payload []byte) []byte {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: id}}, nil)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return []byte(token)
}

func TestVerifyGCP_SignedTokenYieldsZone(t *testing.T) {
	key := newRSAKey(t, 2048)
	keys := gcpKeys(t, key)
	tests := []struct {
		name   string
		mutate func(map[string]any)
		zone   string
	}{
		{name: "as documented", mutate: func(map[string]any) {}, zone: "us-west1-a"},
		{name: "issuer's clock ahead", mutate: func(p map[string]any) { p["iat"] = testNow.Add(30 * time.Second).Unix() }, zone: "us-west1-a"},
		{name: "not-before time in the past", mutate: func(p map[string]any) { p["nbf"] = testNow.Add(-time.Minute).Unix() }, zone: "us-west1-a"},
		{name: "not-before time at the skew limit", mutate: func(p map[string]any) { p["nbf"] = testNow.Add(gcpClockSkew).Unix() }, zone: "us-west1-a"},
		{name: "sub is not a string", mutate: func(p map[string]any) { p["sub"] = 1 }, zone: "us-west1-a"},
		{name: "jti is not a string", mutate: func(p map[string]any) { p["jti"] = 1 }, zone: "us-west1-a"},
		{name: "no zone stated", mutate: func(p map[string]any) {
			p["google"] = map[string]any{"compute_engine": map[string]any{"instance_id": "1"}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := gcpPayload()
			tt.mutate(payload)
			doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, marshalPayload(t, payload))}
			got, err := Verify(doc, testNonce, keys, testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if want := (Claims{InfrastructureProvider: "gcp", Zone: tt.zone}); got != want {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
		})
	}
}

func TestVerifyGCP_Refusals(t *testing.T) {
	key, other := newRSAKey(t, 2048), newRSAKey(t, 2048)
	keys := gcpKeys(t, key)
	signed := func(mutate func(map[string]any)) Document {
		payload := gcpPayload()
		mutate(payload)
		return Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, marshalPayload(t, payload))}
	}
	set := func(name string, value any) Document {
		return signed(func(p map[string]any) { p[name] = value })
	}
	without := func(name string) Document {
		return signed(func(p map[string]any) { delete(p, name) })
	}
	raw := func(token []byte) Document { return Document{Provider: ProviderGCP, Document: token} }
	valid := signed(func(map[string]any) {})
	payload := marshalPayload(t, gcpPayload())

	parts := strings.Split(string(valid.Document), ".")
	moved := gcpPayload()
	moved["google"] = map[string]any{"compute_engine": map[string]any{"zone": "europe-west1-b"}}
	altered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(marshalPayload(t, moved)) + "." + parts[2]
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"` + testKeyID + `"}`))
	audience := gcpPayload()["aud"]
	expired := NewKeys()
	if err := expired.Put(ProviderGCP, keySetJSON(t, rs256JWK(testKeyID, key)), testNow); err != nil {
		t.Fatalf("Put: %v", err)
	}

	tests := []struct {
		name  string
		doc   Document
		nonce []byte
		keys  *Keys
		want  error
		text  string
	}{
		{name: "other key under the same identifier", doc: raw(signToken(t, jose.RS256, testKeyID, other, payload)), want: ErrForged},
		{name: "key not in the set", doc: raw(signToken(t, jose.RS256, "gcp-key-2", key, payload)), want: ErrForged, text: `"gcp-key-2" is not in the held set`},
		{name: "no key identifier", doc: raw(signToken(t, jose.RS256, "", key, payload)), want: ErrForged, text: "is not in the held set"},
		{name: "altered payload", doc: raw([]byte(altered)), want: ErrForged},
		{name: "alg none", doc: raw([]byte(noneHeader + "." + parts[1] + ".")), want: ErrForged, text: `"none"`},
		{name: "alg HMAC keyed with the public key", doc: raw(signToken(t, jose.HS256, testKeyID, key.N.Bytes(), payload)), want: ErrForged, text: `"HS256"`},
		{name: "alg PS256 under the held key", doc: raw(signToken(t, jose.PS256, testKeyID, key, payload)), want: ErrForged, text: `"PS256"`},
		{name: "other issuer", doc: set("iss", "https://issuer.example"), want: ErrForged, text: "issuer"},
		{name: "no issuer", doc: without("iss"), want: ErrForged, text: "issuer"},
		{name: "other nonce", doc: valid, nonce: []byte("another nonce"), want: ErrNonceMismatch},
		{name: "empty nonce", doc: set("aud", "xkms-placement:"), nonce: []byte{}, want: ErrNonceMismatch},
		{name: "nonce without the prefix", doc: set("aud", base64.RawURLEncoding.EncodeToString(testNonce)), want: ErrNonceMismatch},
		{name: "second audience", doc: set("aud", []any{audience, "https://service.example"}), want: ErrNonceMismatch},
		{name: "no audience", doc: without("aud"), want: ErrNonceMismatch},
		{name: "expired", doc: set("exp", testNow.Unix()), want: ErrExpired, text: "expired at"},
		{name: "issued in the future", doc: set("iat", testNow.Add(2*time.Minute).Unix()), want: ErrExpired, text: "issued at"},
		{name: "not valid yet", doc: set("nbf", testNow.Add(10*time.Minute).Unix()), want: ErrExpired, text: "not valid before"},
		{name: "not valid one second past the skew limit", doc: set("nbf", testNow.Add(gcpClockSkew+time.Second).Unix()), want: ErrExpired, text: "not valid before"},
		{name: "no expiry", doc: without("exp"), want: ErrMalformed, text: "no expiry"},
		{name: "no issue time", doc: without("iat"), want: ErrMalformed, text: "no issue time"},
		{name: "no google member", doc: without("google"), want: ErrMalformed, text: "google.compute_engine"},
		{name: "no compute_engine member", doc: set("google", map[string]any{}), want: ErrMalformed, text: "google.compute_engine"},
		{name: "null compute_engine member", doc: set("google", map[string]any{"compute_engine": nil}), want: ErrMalformed, text: "google.compute_engine"},
		{name: "expiry is not a number", doc: set("exp", "text"), want: ErrMalformed, text: "claim exp"},
		{name: "audience is not a string", doc: set("aud", 1), want: ErrMalformed, text: "claim aud"},
		{name: "google member is not an object", doc: set("google", "text"), want: ErrMalformed, text: "claim google"},
		{name: "payload is not an object", doc: raw(signToken(t, jose.RS256, testKeyID, key, []byte("text"))), want: ErrMalformed, text: "payload"},
		{name: "not a token", doc: raw([]byte("text")), want: ErrMalformed},
		{name: "empty document", doc: raw(nil), want: ErrMalformed, text: "empty"},
		{name: "oversized document", doc: signed(func(p map[string]any) { p["pad"] = strings.Repeat("a", maxDocumentSize) }), want: ErrMalformed, text: "over 65536 bytes"},
		{name: "detached signature", doc: Document{Provider: ProviderGCP, Document: valid.Document, Signature: []byte{1}}, want: ErrMalformed, text: "detached"},
		{name: "empty key cache", doc: valid, keys: NewKeys(), want: ErrKeysUnavailable, text: "none held"},
		{name: "no key cache", doc: valid, keys: (*Keys)(nil), want: ErrKeysUnavailable, text: "no key cache"},
		{name: "expired key set", doc: valid, keys: expired, want: ErrKeysUnavailable, text: "expired at"},
		{name: "unknown provider", doc: Document{Provider: "example", Document: valid.Document}, want: ErrUnknownProvider},
		{name: "no provider", doc: Document{Document: valid.Document}, want: ErrUnknownProvider},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nonce, held := tt.nonce, tt.keys
			if nonce == nil {
				nonce = testNonce
			}
			if held == nil && tt.name != "no key cache" {
				held = keys
			}
			got, err := Verify(tt.doc, nonce, held, testNow)
			for _, reason := range []error{ErrForged, ErrNonceMismatch, ErrExpired, ErrKeysUnavailable, ErrMalformed, ErrUnknownProvider} {
				if is := errors.Is(err, reason); is != (reason == tt.want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, reason, is)
				}
			}
			if err != nil && !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error %q does not say %q", err, tt.text)
			}
			if got != (Claims{}) {
				t.Errorf("refused document yields claims %+v", got)
			}
		})
	}
}

// The registered claims are read by their exact names: a member in another
// case neither states nor clears one, and a stated null is malformed.
func TestVerifyGCP_ReadsClaimsByExactName(t *testing.T) {
	key := newRSAKey(t, 2048)
	keys := gcpKeys(t, key)
	claim := func(name string, value any) string {
		out, err := json.Marshal(map[string]any{name: value})
		if err != nil {
			t.Fatalf("marshal claim: %v", err)
		}
		return string(out[1 : len(out)-1])
	}
	future := testNow.Add(10 * time.Minute).Unix()
	past := testNow.Add(-time.Hour).Unix()
	base := gcpPayload()
	tests := []struct {
		name string
		// omit is left out of the payload, and members are added at its end.
		omit    string
		members []string
		want    error
	}{
		{name: "future nbf, then a null NBF", members: []string{claim("nbf", future), claim("NBF", nil)}, want: ErrExpired},
		{name: "future nbf, then a past NBF", members: []string{claim("nbf", future), claim("NBF", past)}, want: ErrExpired},
		{name: "future NBF alone", members: []string{claim("NBF", future)}},
		{name: "past exp, then a later EXP", omit: "exp", members: []string{claim("exp", past), claim("EXP", future)}, want: ErrExpired},
		{name: "past EXP", members: []string{claim("EXP", past)}},
		{name: "EXP alone", omit: "exp", members: []string{claim("EXP", future)}, want: ErrMalformed},
		{name: "IAT alone", omit: "iat", members: []string{claim("IAT", testNow.Unix())}, want: ErrMalformed},
		{name: "AUD alone", omit: "aud", members: []string{claim("AUD", base["aud"])}, want: ErrNonceMismatch},
		{name: "other AUD", members: []string{claim("AUD", "https://service.example")}},
		{name: "ISS alone", omit: "iss", members: []string{claim("ISS", base["iss"])}, want: ErrForged},
		{name: "other ISS", members: []string{claim("ISS", "https://issuer.example")}},
		{name: "null nbf", members: []string{claim("nbf", nil)}, want: ErrMalformed},
		{name: "future nbf, then a null nbf", members: []string{claim("nbf", future), claim("nbf", nil)}, want: ErrMalformed},
		{name: "null exp", omit: "exp", members: []string{claim("exp", nil)}, want: ErrMalformed},
		{name: "null iat", omit: "iat", members: []string{claim("iat", nil)}, want: ErrMalformed},
		{name: "null aud", omit: "aud", members: []string{claim("aud", nil)}, want: ErrMalformed},
		{name: "null iss", omit: "iss", members: []string{claim("iss", nil)}, want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := gcpPayload()
			delete(payload, tt.omit)
			out := marshalPayload(t, payload)
			out = append(out[:len(out)-1], ","+strings.Join(tt.members, ",")+"}"...)
			got, err := Verify(Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, out)}, testNonce, keys, testNow)
			if !errors.Is(err, tt.want) {
				t.Errorf("Verify = %v, want %v", err, tt.want)
			}
			want := Claims{}
			if tt.want == nil {
				want = Claims{InfrastructureProvider: ProviderGCP, Zone: "us-west1-a"}
			}
			if got != want {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
		})
	}
}
