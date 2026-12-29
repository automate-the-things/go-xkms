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
	"errors"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestKeysPut_Refusals(t *testing.T) {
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
	tests := []struct {
		name      string
		provider  Provider
		published []byte
		expires   time.Time
		want      error
	}{
		{"not JSON", ProviderGCP, []byte("text"), later, ErrMalformed},
		{"no keys", ProviderGCP, []byte("{}"), later, ErrMalformed},
		{"malformed key", ProviderGCP, []byte(`{"keys":[{"kty":"RSA","kid":"a"}]}`), later, ErrMalformed},
		{"no key identifier", ProviderGCP, with(func(k *jose.JSONWebKey) { k.KeyID = "" }), later, ErrMalformed},
		{"other algorithm", ProviderGCP, with(func(k *jose.JSONWebKey) { k.Algorithm = "RS512" }), later, ErrMalformed},
		{"encryption key", ProviderGCP, with(func(k *jose.JSONWebKey) { k.Use = "enc" }), later, ErrMalformed},
		{"elliptic-curve key", ProviderGCP, with(func(k *jose.JSONWebKey) { k.Key = ec.Public() }), later, ErrMalformed},
		{"private key", ProviderGCP, with(func(k *jose.JSONWebKey) { k.Key = key }), later, ErrMalformed},
		{"1024-bit key", ProviderGCP, keySetJSON(t, rs256JWK(testKeyID, small)), later, ErrMalformed},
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
