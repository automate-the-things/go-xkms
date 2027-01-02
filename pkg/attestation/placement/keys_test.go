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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// keyOpsSetJSON is the JSON Web Key Set of keys, where key i states the JSON
// value ops[i] as its key_ops, and neither alg nor use.
func keyOpsSetJSON(t *testing.T, keys []jose.JSONWebKey, ops []string) []byte {
	t.Helper()
	set := make([]map[string]json.RawMessage, len(keys))
	for i, jwk := range keys {
		jwk.Algorithm, jwk.Use = "", ""
		out, err := json.Marshal(jwk)
		if err != nil {
			t.Fatalf("marshal key: %v", err)
		}
		if err := json.Unmarshal(out, &set[i]); err != nil {
			t.Fatalf("read key: %v", err)
		}
		set[i]["key_ops"] = json.RawMessage(ops[i])
	}
	out, err := json.Marshal(map[string]any{"keys": set})
	if err != nil {
		t.Fatalf("marshal key set: %v", err)
	}
	return out
}

func TestKeysPut_Refusals(t *testing.T) {
	key := newRSAKey(t, 2048)
	good, later := rs256JWK(testKeyID, key), testNow.Add(time.Hour)
	tests := []struct {
		name      string
		provider  Provider
		published []byte
		expires   time.Time
		want      error
	}{
		{"not JSON", ProviderGCP, []byte("text"), later, ErrMalformed},
		{"no keys", ProviderGCP, []byte("{}"), later, ErrMalformed},
		{"null keys", ProviderGCP, []byte(`{"keys":null}`), later, ErrMalformed},
		{"keys not a list", ProviderGCP, []byte(`{"keys":{}}`), later, ErrMalformed},
		{"keys under another name", ProviderGCP, []byte(`{"KEYS":[]}`), later, ErrMalformed},
		{"one identifier twice", ProviderGCP, keySetJSON(t, good, good), later, ErrMalformed},
		{"no expiry", ProviderGCP, keySetJSON(t, good), time.Time{}, ErrMalformed},
		{"unknown provider", "example", keySetJSON(t, good), later, ErrUnknownProvider},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := gcpKeys(t, key)
			if err := keys.Put(tt.provider, tt.published, tt.expires); !errors.Is(err, tt.want) {
				t.Fatalf("Put = %v, want %v", err, tt.want)
			}
			set, err := keys.current(ProviderGCP, testNow)
			if err != nil {
				t.Fatalf("the held set is gone: %v", err)
			}
			if held := set.rsa[testKeyID]; held == nil || !held.Equal(key.Public()) {
				t.Error("a refused set changed the held keys")
			}
		})
	}
}

// A key list holds JSON objects alone (RFC 7517, section 5). Any other element
// makes the set malformed, which is no withdrawal: the held keys stay.
func TestKeysPut_RefusesAnElementThatIsNoObject(t *testing.T) {
	held, next := newRSAKey(t, 2048), newRSAKey(t, 2048)
	usable, err := json.Marshal(rs256JWK("next", next))
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, held, marshalPayload(t, gcpPayload()))}
	for _, element := range []struct{ name, json string }{
		{"null", `null`},
		{"string", `"text"`},
		{"number", `1`},
		{"array", `[{}]`},
	} {
		for _, list := range []struct{ name, json string }{
			{"alone", element.json},
			{"before a usable key", element.json + ", " + string(usable)},
			{"after a usable key", string(usable) + ", " + element.json},
		} {
			t.Run(element.name+" "+list.name, func(t *testing.T) {
				keys := gcpKeys(t, held)
				err := keys.Put(ProviderGCP, []byte(`{"keys": [ `+list.json+` ]}`), testNow.Add(time.Hour))
				if !errors.Is(err, ErrMalformed) || errors.Is(err, ErrKeysUnavailable) {
					t.Errorf("Put = %v, want %v alone", err, ErrMalformed)
				}
				if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
					t.Errorf("token under the held key: %v", err)
				}
			})
		}
	}
}

// A key set that can be read replaces the held one also when it leaves no key
// to verify with, so a key the provider withdrew is not used until it expires.
func TestKeysPut_WithdrawsTheLastKey(t *testing.T) {
	key, small := newRSAKey(t, 2048), newRSAKey(t, 1024)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	good, later := rs256JWK(testKeyID, key), testNow.Add(time.Hour)
	with := func(mutate func(*jose.JSONWebKey)) []byte {
		jwk := good
		mutate(&jwk)
		return keySetJSON(t, jwk)
	}
	withOps := func(ops string) []byte {
		return keyOpsSetJSON(t, []jose.JSONWebKey{good}, []string{ops})
	}
	tests := []struct {
		name      string
		published []byte
	}{
		{"empty list", []byte(`{"keys":[]}`)},
		{"malformed key", []byte(`{"keys":[{"kty":"RSA","kid":"a"}]}`)},
		{"no key identifier", with(func(k *jose.JSONWebKey) { k.KeyID = "" })},
		{"other algorithm", with(func(k *jose.JSONWebKey) { k.Algorithm = "RS512" })},
		{"encryption key", with(func(k *jose.JSONWebKey) { k.Use = "enc" })},
		{"key_ops for encryption alone", withOps(`["encrypt","wrapKey"]`)},
		{"key_ops empty", withOps(`[]`)},
		{"key_ops null", withOps(`null`)},
		{"key_ops not a list", withOps(`"verify"`)},
		{"key_ops not all strings", withOps(`["verify",1]`)},
		{"key_ops with a null", withOps(`["verify",null]`)},
		{"elliptic-curve key", with(func(k *jose.JSONWebKey) { k.Key = ec.Public() })},
		{"only a key of another kind", keySetJSON(t, jose.JSONWebKey{Key: ec.Public(), KeyID: "ec"})},
		{"private key", with(func(k *jose.JSONWebKey) { k.Key = key })},
		{"1024-bit key", keySetJSON(t, rs256JWK(testKeyID, small))},
	}
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, marshalPayload(t, gcpPayload()))}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := gcpKeys(t, key)
			if err := keys.Put(ProviderGCP, tt.published, later); !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrMalformed) {
				t.Errorf("Put = %v, want %v alone", err, ErrKeysUnavailable)
			}
			got, err := Verify(doc, testNonce, keys, testNow)
			if !errors.Is(err, ErrKeysUnavailable) {
				t.Errorf("token under the withdrawn key: %v, want %v", err, ErrKeysUnavailable)
			}
			if got != (Claims{}) {
				t.Errorf("refused document yields claims %+v", got)
			}
			if err := keys.Put(ProviderGCP, keySetJSON(t, good), later); err != nil {
				t.Fatalf("Put after the withdrawal: %v", err)
			}
			if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
				t.Errorf("token under the key published again: %v", err)
			}
		})
	}
}

// A withdrawal holds no keys, so it needs no expiry to drop the held ones.
func TestKeysPut_WithdrawsWithoutAnExpiry(t *testing.T) {
	key := newRSAKey(t, 2048)
	otherKind := rs256JWK(testKeyID, key)
	otherKind.Use = "enc"
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, marshalPayload(t, gcpPayload()))}
	tests := []struct {
		name      string
		published []byte
	}{
		{"empty list", []byte(`{"keys":[]}`)},
		{"only a key of another kind", keySetJSON(t, otherKind)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := gcpKeys(t, key)
			if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
				t.Fatalf("token under the held key: %v", err)
			}
			if err := keys.Put(ProviderGCP, tt.published, time.Time{}); !errors.Is(err, ErrKeysUnavailable) || errors.Is(err, ErrMalformed) {
				t.Errorf("Put = %v, want %v alone", err, ErrKeysUnavailable)
			}
			got, err := Verify(doc, testNonce, keys, testNow)
			if !errors.Is(err, ErrKeysUnavailable) {
				t.Errorf("token under the withdrawn key: %v, want %v", err, ErrKeysUnavailable)
			}
			if got != (Claims{}) {
				t.Errorf("refused document yields claims %+v", got)
			}
		})
	}
}

func TestKeysPut_ReadsKeysByExactName(t *testing.T) {
	key := newRSAKey(t, 2048)
	published := keySetJSON(t, rs256JWK(testKeyID, key))
	published = append(published[:len(published)-1], `,"KEYS":[]}`...)
	keys := NewKeys()
	if err := keys.Put(ProviderGCP, published, testNow.Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if set, err := keys.current(ProviderGCP, testNow); err != nil || set.rsa[testKeyID] == nil {
		t.Errorf("the published key is not held: %v", err)
	}
}

func TestKeysPut_ReplacesTheSet(t *testing.T) {
	old, rotated := newRSAKey(t, 2048), newRSAKey(t, 2048)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	keys := gcpKeys(t, old)
	// The key of another kind is left out and does not refuse the set.
	published := keySetJSON(t, jose.JSONWebKey{Key: ec.Public(), KeyID: "ec"}, rs256JWK("rotated", rotated))
	if err := keys.Put(ProviderGCP, published, testNow.Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	payload := marshalPayload(t, gcpPayload())
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, "rotated", rotated, payload)}
	if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
		t.Errorf("token under the new key: %v", err)
	}
	doc.Document = signToken(t, jose.RS256, testKeyID, old, payload)
	if _, err := Verify(doc, testNonce, keys, testNow); !errors.Is(err, ErrForged) {
		t.Errorf("token under the replaced key: %v, want %v", err, ErrForged)
	}
}

func TestKeysPut_LeavesOutAKeyNotForVerification(t *testing.T) {
	signing, encryption := newRSAKey(t, 2048), newRSAKey(t, 2048)
	keys := NewKeys()
	published := keyOpsSetJSON(t,
		[]jose.JSONWebKey{rs256JWK("signing", signing), rs256JWK("encryption", encryption)},
		[]string{`["verify"]`, `["encrypt"]`})
	if err := keys.Put(ProviderGCP, published, testNow.Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	payload := marshalPayload(t, gcpPayload())
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, "signing", signing, payload)}
	if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
		t.Errorf("token under the verification key: %v", err)
	}
	doc.Document = signToken(t, jose.RS256, "encryption", encryption, payload)
	got, err := Verify(doc, testNonce, keys, testNow)
	if !errors.Is(err, ErrForged) {
		t.Errorf("token under the encryption key: %v, want %v", err, ErrForged)
	}
	if got != (Claims{}) {
		t.Errorf("refused document yields claims %+v", got)
	}
}

// Run with -race: a refresh and a verification share the cache.
func TestKeys_ConcurrentPutAndVerify(t *testing.T) {
	key := newRSAKey(t, 2048)
	keys := gcpKeys(t, key)
	published := keySetJSON(t, rs256JWK(testKeyID, key))
	doc := Document{Provider: ProviderGCP, Document: signToken(t, jose.RS256, testKeyID, key, marshalPayload(t, gcpPayload()))}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := keys.Put(ProviderGCP, published, testNow.Add(time.Hour)); err != nil {
				t.Errorf("Put: %v", err)
			}
		})
		wg.Go(func() {
			if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
				t.Errorf("Verify: %v", err)
			}
		})
	}
	wg.Wait()
}
