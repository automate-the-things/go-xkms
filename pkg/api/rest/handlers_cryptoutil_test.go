// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package rest

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// newCryptoUtilRESTFixture is newKeyVersionRESTFixture with the keyless
// /random and /hash routes mounted too, and an AES-256-GCM key "aead".
func newCryptoUtilRESTFixture(t *testing.T) *keyVersionRESTFixture {
	t.Helper()
	f := newKeyVersionRESTFixture(t)
	handlers := NewHandlerContext("1.0.0")
	handlers.SetXKMSService(f.svc)
	server := &Server{handlers: handlers}
	for _, spec := range Routes() {
		if spec.Pattern == "/api/v1/random" || spec.Pattern == "/api/v1/hash" {
			f.router.Method(spec.Method, spec.Pattern, spec.Handler(server))
		}
	}
	f.generate("aead", "aes-256-gcm")
	return f
}

// postCryptoUtil posts req to path, requires a 200 and decodes the response.
func postCryptoUtil[R any](f *keyVersionRESTFixture, path string, req any) R {
	f.t.Helper()
	body, err := json.Marshal(req)
	require.NoError(f.t, err)
	w := f.serve(http.MethodPost, path, string(body))
	require.Equal(f.t, http.StatusOK, w.Code, w.Body.String())
	var resp R
	require.NoError(f.t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp
}

// seal encrypts plaintext under keyID through the service.
func (f *keyVersionRESTFixture) seal(keyID, plaintext, aad string) *transport.EncryptResponse {
	f.t.Helper()
	sealed, err := f.svc.Encrypt(context.Background(), &transport.EncryptRequest{
		Backend: "software", KeyID: keyID, Plaintext: []byte(plaintext), AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return sealed
}

// open decrypts sealed under keyID through the service.
func (f *keyVersionRESTFixture) open(keyID string, sealed *transport.EncryptResponse, aad string) []byte {
	f.t.Helper()
	require.NotNil(f.t, sealed)
	opened, err := f.svc.Decrypt(context.Background(), &transport.DecryptRequest{
		Backend: "software", KeyID: keyID, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
		Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return opened.Plaintext
}

// TestCryptoUtilREST_Rewrap moves a ciphertext to a second key, which opens
// it to the original plaintext.
func TestCryptoUtilREST_Rewrap(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	f.generate("target", "aes-256-gcm")
	sealed := f.seal("aead", "secret", "aad")

	resp := postCryptoUtil[transport.RewrapResponse](f, "/api/v1/keys/rewrap", transport.RewrapRequest{
		Source: &transport.DecryptRequest{
			Backend: "software", KeyID: "aead", Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
			Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte("aad"),
		},
		TargetKeyID: "target",
	})
	assert.Equal(t, uint32(1), resp.SourceKeyVersion)
	assert.Equal(t, "secret", string(f.open("target", resp.Wrapped, "aad")))
}

// TestCryptoUtilREST_EncryptBatch encrypts each item under the key the path
// names, whatever key the body names.
func TestCryptoUtilREST_EncryptBatch(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)

	resp := postCryptoUtil[transport.EncryptBatchResponse](f, "/api/v1/keys/aead/encrypt-batch?backend=software", transport.EncryptBatchRequest{
		KeyID: "ghost",
		Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}, {Plaintext: []byte("two"), AdditionalData: []byte("aad")}},
	})
	require.Len(t, resp.Results, 2)
	assert.Empty(t, resp.Results[0].Error)
	assert.Equal(t, "one", string(f.open("aead", resp.Results[0].Result, "")))
	assert.Empty(t, resp.Results[1].Error)
	assert.Equal(t, "two", string(f.open("aead", resp.Results[1].Result, "aad")))
}

// TestCryptoUtilREST_DecryptBatch returns each item's plaintext, and a bad
// item's error in its own slot.
func TestCryptoUtilREST_DecryptBatch(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	sealed := f.seal("aead", "one", "aad")

	resp := postCryptoUtil[transport.DecryptBatchResponse](f, "/api/v1/keys/aead/decrypt-batch", transport.DecryptBatchRequest{
		Backend: "software",
		Items: []transport.DecryptBatchItem{
			{
				Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag,
				GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte("aad"),
			},
			{Ciphertext: []byte("garbage")},
		},
	})
	require.Len(t, resp.Results, 2)
	assert.Empty(t, resp.Results[0].Error)
	assert.Equal(t, "one", string(resp.Results[0].Plaintext))
	assert.Equal(t, uint32(1), resp.Results[0].KeyVersion)
	assert.NotEmpty(t, resp.Results[1].Error)
	assert.Empty(t, resp.Results[1].Plaintext)
}

// TestCryptoUtilREST_GenerateDataKey returns a data key whose wrapped form
// opens to the same bytes.
func TestCryptoUtilREST_GenerateDataKey(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)

	resp := postCryptoUtil[transport.GenerateDataKeyResponse](f, "/api/v1/keys/aead/data-key", transport.GenerateDataKeyRequest{
		Backend: "software", KeySize: 16, AdditionalData: []byte("aad"),
	})
	require.Len(t, resp.Plaintext, 16)
	assert.Equal(t, resp.Plaintext, f.open("aead", resp.Wrapped, "aad"))
}

// TestCryptoUtilREST_GenerateWrappedDataKey returns the data key wrapped and
// nothing else.
func TestCryptoUtilREST_GenerateWrappedDataKey(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)

	raw := postCryptoUtil[map[string]json.RawMessage](f, "/api/v1/keys/aead/wrapped-data-key", transport.GenerateDataKeyRequest{
		Backend: "software", KeySize: 24, AdditionalData: []byte("aad"),
	})
	require.Contains(t, raw, "wrapped")
	assert.Len(t, raw, 1, "only the wrapped key is returned")
	var wrapped transport.EncryptResponse
	require.NoError(t, json.Unmarshal(raw["wrapped"], &wrapped))
	assert.Len(t, f.open("aead", &wrapped, "aad"), 24)
}

// TestCryptoUtilREST_GenerateHMAC returns the MAC the service computes with
// the key the path names, whatever key the body names.
func TestCryptoUtilREST_GenerateHMAC(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	req := transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), Hash: "SHA-512"}
	want, err := f.svc.GenerateHMAC(context.Background(), &req)
	require.NoError(t, err)

	req.KeyID = "ghost"
	resp := postCryptoUtil[transport.GenerateHMACResponse](f, "/api/v1/keys/aead/hmac", req)
	assert.Len(t, resp.MAC, sha512.Size)
	assert.Equal(t, want.MAC, resp.MAC)
	assert.Equal(t, uint32(1), resp.KeyVersion)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// TestCryptoUtilREST_VerifyHMAC accepts the key's MAC, and answers one of
// other data as invalid rather than as an error.
func TestCryptoUtilREST_VerifyHMAC(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	mac, err := f.svc.GenerateHMAC(context.Background(), &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message")})
	require.NoError(t, err)

	const path = "/api/v1/keys/aead/hmac/verify"
	resp := postCryptoUtil[transport.VerifyHMACResponse](f, path, transport.VerifyHMACRequest{Backend: "software", Data: []byte("message"), MAC: mac.MAC})
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	resp = postCryptoUtil[transport.VerifyHMACResponse](f, path, transport.VerifyHMACRequest{Backend: "software", Data: []byte("other"), MAC: mac.MAC})
	assert.False(t, resp.Valid)
}

// TestCryptoUtilREST_VerifyHMAC_KeyVersion verifies a MAC of version 1
// after a rotation: valid when the request names version 1, not valid when it
// names version 2.
func TestCryptoUtilREST_VerifyHMAC_KeyVersion(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	mac, err := f.svc.GenerateHMAC(context.Background(), &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message")})
	require.NoError(t, err)
	require.Equal(t, uint32(1), mac.KeyVersion)
	require.Equal(t, uint32(2), f.rotate("aead"))

	const path = "/api/v1/keys/aead/hmac/verify"
	req := transport.VerifyHMACRequest{Backend: "software", Data: []byte("message"), MAC: mac.MAC, KeyVersion: 1}
	resp := postCryptoUtil[transport.VerifyHMACResponse](f, path, req)
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	req.KeyVersion = 2
	resp = postCryptoUtil[transport.VerifyHMACResponse](f, path, req)
	assert.False(t, resp.Valid)
}

// TestCryptoUtilREST_GenerateRandom returns the requested number of bytes,
// different on each call.
func TestCryptoUtilREST_GenerateRandom(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)

	first := postCryptoUtil[transport.GenerateRandomResponse](f, "/api/v1/random", transport.GenerateRandomRequest{Length: 32})
	second := postCryptoUtil[transport.GenerateRandomResponse](f, "/api/v1/random", transport.GenerateRandomRequest{Length: 32})
	assert.Len(t, first.Random, 32)
	assert.Len(t, second.Random, 32)
	assert.NotEqual(t, first.Random, second.Random)
}

// TestCryptoUtilREST_Hash returns the digest under the default and a named
// hash.
func TestCryptoUtilREST_Hash(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	data := []byte("message")

	resp := postCryptoUtil[transport.HashResponse](f, "/api/v1/hash", transport.HashRequest{Data: data})
	want256 := sha256.Sum256(data)
	assert.Equal(t, want256[:], resp.Digest)
	assert.Equal(t, "SHA-256", resp.Hash)

	resp = postCryptoUtil[transport.HashResponse](f, "/api/v1/hash", transport.HashRequest{Data: data, Hash: "SHA-512"})
	want512 := sha512.Sum512(data)
	assert.Equal(t, want512[:], resp.Digest)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// TestCryptoUtilREST_MapsErrors proves each bad input is answered 400 with a
// message naming the fault.
func TestCryptoUtilREST_MapsErrors(t *testing.T) {
	f := newCryptoUtilRESTFixture(t)
	const key = "/api/v1/keys/aead"

	tests := []struct {
		name, path string
		req        any
		message    string
	}{
		{"rewrap without source", "/api/v1/keys/rewrap", transport.RewrapRequest{TargetKeyID: "aead"}, ErrInvalidRequest.Error()},
		{"empty encrypt batch", key + "/encrypt-batch", transport.EncryptBatchRequest{Backend: "software"}, "batch has 0 items"},
		{"oversized encrypt batch", key + "/encrypt-batch", transport.EncryptBatchRequest{
			Backend: "software", Items: make([]transport.EncryptBatchItem, transport.MaxBatchItems+1),
		}, "batch has 101 items"},
		{"empty decrypt batch", key + "/decrypt-batch", transport.DecryptBatchRequest{Backend: "software"}, "batch has 0 items"},
		{"oversized decrypt batch", key + "/decrypt-batch", transport.DecryptBatchRequest{
			Backend: "software", Items: make([]transport.DecryptBatchItem, transport.MaxBatchItems+1),
		}, "batch has 101 items"},
		{"data key size", key + "/data-key", transport.GenerateDataKeyRequest{Backend: "software", KeySize: 20}, "data key size 20"},
		{"wrapped data key size", key + "/wrapped-data-key", transport.GenerateDataKeyRequest{Backend: "software", KeySize: 20}, "data key size 20"},
		{"hmac hash", key + "/hmac", transport.GenerateHMACRequest{Backend: "software", Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
		{"verify hmac hash", key + "/hmac/verify", transport.VerifyHMACRequest{Backend: "software", Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
		{"zero random length", "/api/v1/random", transport.GenerateRandomRequest{}, "random length 0"},
		{"oversized random length", "/api/v1/random", transport.GenerateRandomRequest{Length: transport.MaxRandomBytes + 1}, "random length 1025"},
		{"digest hash", "/api/v1/hash", transport.HashRequest{Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, err := json.Marshal(tt.req)
			require.NoError(t, err)
			w := f.serve(http.MethodPost, tt.path, string(body))
			assert.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
			assert.Contains(t, w.Body.String(), tt.message)
		})
	}
}
