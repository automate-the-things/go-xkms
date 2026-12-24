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

package mcp

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// cryptoUtilFixture is a server over a real service holding an AES-256-GCM
// key "aead".
type cryptoUtilFixture struct {
	t      *testing.T
	server *Server
	svc    *xkms.XKMSService
}

func newCryptoUtilFixture(t *testing.T) *cryptoUtilFixture {
	t.Helper()
	f := &cryptoUtilFixture{t: t, server: createTestServer(t)}
	svc, err := xkms.Get()
	require.NoError(t, err)
	f.svc = svc
	f.generate("aead")
	return f
}

// generate creates an AES-256-GCM key through the dispatcher.
func (f *cryptoUtilFixture) generate(keyID string) {
	f.t.Helper()
	_, err := invokeAs(f.t, f.server, "", "xkms.generateKey", GenerateKeyParams{
		KeyID: keyID, Backend: "software", KeyType: "encryption", Algorithm: "aes-256-gcm",
	})
	require.NoError(f.t, err)
}

// callCryptoUtil invokes method through the dispatcher, requires success and
// decodes the result.
func callCryptoUtil[R any](f *cryptoUtilFixture, method string, params any) R {
	f.t.Helper()
	raw, err := invokeAs(f.t, f.server, "", method, params)
	require.NoError(f.t, err)
	var resp R
	require.NoError(f.t, json.Unmarshal(raw, &resp))
	return resp
}

// seal encrypts plaintext under keyID through the service.
func (f *cryptoUtilFixture) seal(keyID, plaintext, aad string) *transport.EncryptResponse {
	f.t.Helper()
	sealed, err := f.svc.Encrypt(context.Background(), &transport.EncryptRequest{
		Backend: "software", KeyID: keyID, Plaintext: []byte(plaintext), AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return sealed
}

// open decrypts sealed under keyID through the service.
func (f *cryptoUtilFixture) open(keyID string, sealed *transport.EncryptResponse, aad string) []byte {
	f.t.Helper()
	require.NotNil(f.t, sealed)
	opened, err := f.svc.Decrypt(context.Background(), &transport.DecryptRequest{
		Backend: "software", KeyID: keyID, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
		Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return opened.Plaintext
}

// TestCryptoUtilTools_Rewrap moves a ciphertext to a second key, which opens
// it to the original plaintext.
func TestCryptoUtilTools_Rewrap(t *testing.T) {
	f := newCryptoUtilFixture(t)
	f.generate("target")
	sealed := f.seal("aead", "secret", "aad")

	resp := callCryptoUtil[transport.RewrapResponse](f, "xkms.rewrap", transport.RewrapRequest{
		Source: &transport.DecryptRequest{
			Backend: "software", KeyID: "aead", Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
			Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte("aad"),
		},
		TargetKeyID: "target",
	})
	assert.Equal(t, uint32(1), resp.SourceKeyVersion)
	assert.Equal(t, "secret", string(f.open("target", resp.Wrapped, "aad")))
}

// TestCryptoUtilTools_EncryptBatch encrypts each item under the named key.
func TestCryptoUtilTools_EncryptBatch(t *testing.T) {
	f := newCryptoUtilFixture(t)

	resp := callCryptoUtil[transport.EncryptBatchResponse](f, "xkms.encryptBatch", transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead",
		Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}, {Plaintext: []byte("two"), AdditionalData: []byte("aad")}},
	})
	require.Len(t, resp.Results, 2)
	assert.Empty(t, resp.Results[0].Error)
	assert.Equal(t, "one", string(f.open("aead", resp.Results[0].Result, "")))
	assert.Empty(t, resp.Results[1].Error)
	assert.Equal(t, "two", string(f.open("aead", resp.Results[1].Result, "aad")))
}

// TestCryptoUtilTools_DecryptBatch returns each item's plaintext, and a bad
// item's error in its own slot.
func TestCryptoUtilTools_DecryptBatch(t *testing.T) {
	f := newCryptoUtilFixture(t)
	sealed := f.seal("aead", "one", "aad")

	resp := callCryptoUtil[transport.DecryptBatchResponse](f, "xkms.decryptBatch", transport.DecryptBatchRequest{
		Backend: "software", KeyID: "aead",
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

// TestCryptoUtilTools_GenerateDataKey returns a data key whose wrapped form
// opens to the same bytes.
func TestCryptoUtilTools_GenerateDataKey(t *testing.T) {
	f := newCryptoUtilFixture(t)

	resp := callCryptoUtil[transport.GenerateDataKeyResponse](f, "xkms.generateDataKey", transport.GenerateDataKeyRequest{
		Backend: "software", KeyID: "aead", KeySize: 16, AdditionalData: []byte("aad"),
	})
	require.Len(t, resp.Plaintext, 16)
	assert.Equal(t, resp.Plaintext, f.open("aead", resp.Wrapped, "aad"))
}

// TestCryptoUtilTools_GenerateWrappedDataKey returns the data key wrapped and
// nothing else.
func TestCryptoUtilTools_GenerateWrappedDataKey(t *testing.T) {
	f := newCryptoUtilFixture(t)

	raw := callCryptoUtil[map[string]json.RawMessage](f, "xkms.generateWrappedDataKey", transport.GenerateDataKeyRequest{
		Backend: "software", KeyID: "aead", KeySize: 24, AdditionalData: []byte("aad"),
	})
	require.Contains(t, raw, "wrapped")
	assert.Len(t, raw, 1, "only the wrapped key is returned")
	var wrapped transport.EncryptResponse
	require.NoError(t, json.Unmarshal(raw["wrapped"], &wrapped))
	assert.Len(t, f.open("aead", &wrapped, "aad"), 24)
}

// TestCryptoUtilTools_GenerateHMAC returns the MAC the service computes with
// the same key.
func TestCryptoUtilTools_GenerateHMAC(t *testing.T) {
	f := newCryptoUtilFixture(t)
	req := transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), Hash: "SHA-512"}
	want, err := f.svc.GenerateHMAC(context.Background(), &req)
	require.NoError(t, err)

	resp := callCryptoUtil[transport.GenerateHMACResponse](f, "xkms.generateHMAC", req)
	assert.Len(t, resp.MAC, sha512.Size)
	assert.Equal(t, want.MAC, resp.MAC)
	assert.Equal(t, uint32(1), resp.KeyVersion)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// TestCryptoUtilTools_VerifyHMAC accepts the key's MAC, and answers one of
// other data as invalid rather than as an error.
func TestCryptoUtilTools_VerifyHMAC(t *testing.T) {
	f := newCryptoUtilFixture(t)
	mac, err := f.svc.GenerateHMAC(context.Background(), &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message")})
	require.NoError(t, err)

	req := transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), MAC: mac.MAC}
	resp := callCryptoUtil[transport.VerifyHMACResponse](f, "xkms.verifyHMAC", req)
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	req.Data = []byte("other")
	resp = callCryptoUtil[transport.VerifyHMACResponse](f, "xkms.verifyHMAC", req)
	assert.False(t, resp.Valid)
}

// TestCryptoUtilTools_VerifyHMAC_KeyVersion verifies a MAC of version 1
// after a rotation: valid when the request names version 1, not valid when it
// names version 2.
func TestCryptoUtilTools_VerifyHMAC_KeyVersion(t *testing.T) {
	f := newCryptoUtilFixture(t)
	mac, err := f.svc.GenerateHMAC(context.Background(), &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message")})
	require.NoError(t, err)
	require.Equal(t, uint32(1), mac.KeyVersion)
	_, err = invokeAs(t, f.server, "", "xkms.rotateKey", RotateKeyParams{KeyID: "aead", Backend: "software"})
	require.NoError(t, err)
	rotated, err := f.svc.GenerateHMAC(context.Background(), &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message")})
	require.NoError(t, err)
	require.Equal(t, uint32(2), rotated.KeyVersion)

	req := transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), MAC: mac.MAC, KeyVersion: 1}
	resp := callCryptoUtil[transport.VerifyHMACResponse](f, "xkms.verifyHMAC", req)
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	req.KeyVersion = 2
	resp = callCryptoUtil[transport.VerifyHMACResponse](f, "xkms.verifyHMAC", req)
	assert.False(t, resp.Valid)
}

// TestCryptoUtilTools_GenerateRandom returns the requested number of bytes,
// different on each call.
func TestCryptoUtilTools_GenerateRandom(t *testing.T) {
	f := newCryptoUtilFixture(t)

	first := callCryptoUtil[transport.GenerateRandomResponse](f, "xkms.generateRandom", transport.GenerateRandomRequest{Length: 32})
	second := callCryptoUtil[transport.GenerateRandomResponse](f, "xkms.generateRandom", transport.GenerateRandomRequest{Length: 32})
	assert.Len(t, first.Random, 32)
	assert.Len(t, second.Random, 32)
	assert.NotEqual(t, first.Random, second.Random)
}

// TestCryptoUtilTools_Hash returns the digest under the default and a named
// hash.
func TestCryptoUtilTools_Hash(t *testing.T) {
	f := newCryptoUtilFixture(t)
	data := []byte("message")

	resp := callCryptoUtil[transport.HashResponse](f, "xkms.hash", transport.HashRequest{Data: data})
	want256 := sha256.Sum256(data)
	assert.Equal(t, want256[:], resp.Digest)
	assert.Equal(t, "SHA-256", resp.Hash)

	resp = callCryptoUtil[transport.HashResponse](f, "xkms.hash", transport.HashRequest{Data: data, Hash: "SHA-512"})
	want512 := sha512.Sum512(data)
	assert.Equal(t, want512[:], resp.Digest)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// TestCryptoUtilTools_MapErrors proves each bad input is answered as invalid
// params with a message naming the fault.
func TestCryptoUtilTools_MapErrors(t *testing.T) {
	f := newCryptoUtilFixture(t)

	tests := []struct {
		name, method string
		params       any
		message      string
	}{
		{"rewrap without source", "xkms.rewrap", transport.RewrapRequest{TargetKeyID: "aead"}, "key_id is required"},
		{"empty encrypt batch", "xkms.encryptBatch", transport.EncryptBatchRequest{Backend: "software", KeyID: "aead"}, "batch has 0 items"},
		{"oversized encrypt batch", "xkms.encryptBatch", transport.EncryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: make([]transport.EncryptBatchItem, transport.MaxBatchItems+1),
		}, "batch has 101 items"},
		{"empty decrypt batch", "xkms.decryptBatch", transport.DecryptBatchRequest{Backend: "software", KeyID: "aead"}, "batch has 0 items"},
		{"oversized decrypt batch", "xkms.decryptBatch", transport.DecryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: make([]transport.DecryptBatchItem, transport.MaxBatchItems+1),
		}, "batch has 101 items"},
		{"data key size", "xkms.generateDataKey", transport.GenerateDataKeyRequest{Backend: "software", KeyID: "aead", KeySize: 20}, "data key size 20"},
		{"wrapped data key size", "xkms.generateWrappedDataKey", transport.GenerateDataKeyRequest{Backend: "software", KeyID: "aead", KeySize: 20}, "data key size 20"},
		{"hmac hash", "xkms.generateHMAC", transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
		{"verify hmac hash", "xkms.verifyHMAC", transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
		{"zero random length", "xkms.generateRandom", transport.GenerateRandomRequest{}, "random length 0"},
		{"oversized random length", "xkms.generateRandom", transport.GenerateRandomRequest{Length: transport.MaxRandomBytes + 1}, "random length 1025"},
		{"digest hash", "xkms.hash", transport.HashRequest{Hash: "WHIRLPOOL"}, "WHIRLPOOL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := invokeAs(t, f.server, "", tt.method, tt.params)
			require.Error(t, err)
			code, message := ClientError(err)
			assert.Equal(t, ErrCodeInvalidParams, code, message)
			assert.Contains(t, message, tt.message)
		})
	}
}
