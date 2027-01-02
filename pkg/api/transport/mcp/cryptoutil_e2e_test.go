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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// cryptoUtilE2E is this package's Transport connected to the derived
// KeystoreService tools of a real service, which records key versions and
// holds an AES-256-GCM key "aead". Results are checked against svc, not through the tools.
type cryptoUtilE2E struct {
	t   *testing.T
	tr  *Transport
	svc *xkms.XKMSService
}

func newCryptoUtilE2E(t *testing.T) *cryptoUtilE2E {
	t.Helper()
	backend, registry := newE2EBackendWithBarrier(t)
	svc, err := xkms.Get()
	require.NoError(t, err)
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	f := &cryptoUtilE2E{t: t, tr: connectInProcessToModule(t, backend, registry), svc: svc}
	f.generate("aead")
	return f
}

// generate creates an AES-256-GCM key.
func (f *cryptoUtilE2E) generate(keyID string) {
	f.t.Helper()
	_, err := f.tr.GenerateKey(systemCallerCtx(), &transport.GenerateKeyRequest{
		KeyID: keyID, Backend: "software", KeyType: "encryption", Algorithm: "aes-256-gcm",
	})
	require.NoError(f.t, err)
}

// seal encrypts plaintext under keyID through the service.
func (f *cryptoUtilE2E) seal(keyID, plaintext, aad string) *transport.EncryptResponse {
	f.t.Helper()
	sealed, err := f.svc.Encrypt(systemCallerCtx(), &transport.EncryptRequest{
		Backend: "software", KeyID: keyID, Plaintext: []byte(plaintext), AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return sealed
}

// open decrypts sealed under keyID through the service.
func (f *cryptoUtilE2E) open(keyID string, sealed *transport.EncryptResponse, aad string) []byte {
	f.t.Helper()
	require.NotNil(f.t, sealed)
	opened, err := f.svc.Decrypt(systemCallerCtx(), &transport.DecryptRequest{
		Backend: "software", KeyID: keyID, Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
		Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte(aad),
	})
	require.NoError(f.t, err)
	return opened.Plaintext
}

// mac computes the MAC of data under "aead" through the service.
func (f *cryptoUtilE2E) mac(data, hash string) *transport.GenerateHMACResponse {
	f.t.Helper()
	mac, err := f.svc.GenerateHMAC(systemCallerCtx(), &transport.GenerateHMACRequest{
		Backend: "software", KeyID: "aead", Data: []byte(data), Hash: hash,
	})
	require.NoError(f.t, err)
	return mac
}

// TestE2E_CryptoUtil_Rewrap moves a ciphertext to a second key, which opens
// it to the original plaintext.
func TestE2E_CryptoUtil_Rewrap(t *testing.T) {
	f := newCryptoUtilE2E(t)
	f.generate("target")
	sealed := f.seal("aead", "secret", "aad")

	resp, err := f.tr.Rewrap(systemCallerCtx(), &transport.RewrapRequest{
		Source: &transport.DecryptRequest{
			Backend: "software", KeyID: "aead", Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce,
			Tag: sealed.Tag, GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte("aad"),
		},
		TargetKeyID: "target",
	})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), resp.SourceKeyVersion)
	assert.Equal(t, "secret", string(f.open("target", resp.Wrapped, "aad")))
}

// TestE2E_CryptoUtil_EncryptBatch encrypts each item under the named key.
func TestE2E_CryptoUtil_EncryptBatch(t *testing.T) {
	f := newCryptoUtilE2E(t)

	resp, err := f.tr.EncryptBatch(systemCallerCtx(), &transport.EncryptBatchRequest{
		Backend: "software", KeyID: "aead",
		Items: []transport.EncryptBatchItem{{Plaintext: []byte("one")}, {Plaintext: []byte("two"), AdditionalData: []byte("aad")}},
	})
	require.NoError(t, err)
	require.Len(t, resp.Results, 2)
	assert.Empty(t, resp.Results[0].Error)
	assert.Equal(t, "one", string(f.open("aead", resp.Results[0].Result, "")))
	assert.Empty(t, resp.Results[1].Error)
	assert.Equal(t, "two", string(f.open("aead", resp.Results[1].Result, "aad")))
}

// TestE2E_CryptoUtil_DecryptBatch returns each item's plaintext, and a bad
// item's error in its own slot.
func TestE2E_CryptoUtil_DecryptBatch(t *testing.T) {
	f := newCryptoUtilE2E(t)
	sealed := f.seal("aead", "one", "aad")

	resp, err := f.tr.DecryptBatch(systemCallerCtx(), &transport.DecryptBatchRequest{
		Backend: "software", KeyID: "aead",
		Items: []transport.DecryptBatchItem{
			{
				Ciphertext: sealed.Ciphertext, Nonce: sealed.Nonce, Tag: sealed.Tag,
				GCMNonceMode: sealed.GCMNonceMode, AdditionalData: []byte("aad"),
			},
			{Ciphertext: []byte("garbage")},
		},
	})
	require.NoError(t, err)
	require.Len(t, resp.Results, 2)
	assert.Empty(t, resp.Results[0].Error)
	assert.Equal(t, "one", string(resp.Results[0].Plaintext))
	assert.Equal(t, uint32(1), resp.Results[0].KeyVersion)
	assert.NotEmpty(t, resp.Results[1].Error)
	assert.Empty(t, resp.Results[1].Plaintext)
}

// TestE2E_CryptoUtil_GenerateDataKey returns a data key whose wrapped form
// opens to the same bytes.
func TestE2E_CryptoUtil_GenerateDataKey(t *testing.T) {
	f := newCryptoUtilE2E(t)

	resp, err := f.tr.GenerateDataKey(systemCallerCtx(), &transport.GenerateDataKeyRequest{
		Backend: "software", KeyID: "aead", KeySize: 16, AdditionalData: []byte("aad"),
	})
	require.NoError(t, err)
	require.Len(t, resp.Plaintext, 16)
	assert.Equal(t, resp.Plaintext, f.open("aead", resp.Wrapped, "aad"))
}

// TestE2E_CryptoUtil_GenerateWrappedDataKey returns a wrapped data key that
// opens to a key of the requested size.
func TestE2E_CryptoUtil_GenerateWrappedDataKey(t *testing.T) {
	f := newCryptoUtilE2E(t)

	resp, err := f.tr.GenerateWrappedDataKey(systemCallerCtx(), &transport.GenerateDataKeyRequest{
		Backend: "software", KeyID: "aead", KeySize: 24, AdditionalData: []byte("aad"),
	})
	require.NoError(t, err)
	assert.Len(t, f.open("aead", resp.Wrapped, "aad"), 24)
}

// TestE2E_CryptoUtil_GenerateHMAC returns the MAC the service computes with
// the same key.
func TestE2E_CryptoUtil_GenerateHMAC(t *testing.T) {
	f := newCryptoUtilE2E(t)

	resp, err := f.tr.GenerateHMAC(systemCallerCtx(), &transport.GenerateHMACRequest{
		Backend: "software", KeyID: "aead", Data: []byte("message"), Hash: "SHA-512",
	})
	require.NoError(t, err)
	assert.Len(t, resp.MAC, sha512.Size)
	assert.Equal(t, f.mac("message", "SHA-512").MAC, resp.MAC)
	assert.Equal(t, uint32(1), resp.KeyVersion)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// TestE2E_CryptoUtil_VerifyHMAC accepts the key's MAC, and answers one of
// other data as invalid rather than as an error.
func TestE2E_CryptoUtil_VerifyHMAC(t *testing.T) {
	f := newCryptoUtilE2E(t)

	req := &transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), MAC: f.mac("message", "").MAC}
	resp, err := f.tr.VerifyHMAC(systemCallerCtx(), req)
	require.NoError(t, err)
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	req.Data = []byte("other")
	resp, err = f.tr.VerifyHMAC(systemCallerCtx(), req)
	require.NoError(t, err)
	assert.False(t, resp.Valid)
}

// TestE2E_CryptoUtil_VerifyHMAC_KeyVersion verifies a MAC of version 1 after
// a rotation: valid when the request names version 1, not valid when it names
// version 2.
func TestE2E_CryptoUtil_VerifyHMAC_KeyVersion(t *testing.T) {
	f := newCryptoUtilE2E(t)
	mac := f.mac("message", "")
	require.Equal(t, uint32(1), mac.KeyVersion)
	_, err := f.tr.RotateKey(systemCallerCtx(), &transport.RotateKeyRequest{Backend: "software", KeyID: "aead"})
	require.NoError(t, err)
	require.Equal(t, uint32(2), f.mac("message", "").KeyVersion)

	req := &transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Data: []byte("message"), MAC: mac.MAC, KeyVersion: 1}
	resp, err := f.tr.VerifyHMAC(systemCallerCtx(), req)
	require.NoError(t, err)
	assert.True(t, resp.Valid)
	assert.Equal(t, uint32(1), resp.KeyVersion)

	req.KeyVersion = 2
	resp, err = f.tr.VerifyHMAC(systemCallerCtx(), req)
	require.NoError(t, err)
	assert.False(t, resp.Valid)
}

// TestE2E_CryptoUtil_GenerateRandom returns the requested number of bytes,
// different on each call.
func TestE2E_CryptoUtil_GenerateRandom(t *testing.T) {
	f := newCryptoUtilE2E(t)

	first, err := f.tr.GenerateRandom(systemCallerCtx(), &transport.GenerateRandomRequest{Length: 32})
	require.NoError(t, err)
	second, err := f.tr.GenerateRandom(systemCallerCtx(), &transport.GenerateRandomRequest{Length: 32})
	require.NoError(t, err)
	assert.Len(t, first.Random, 32)
	assert.Len(t, second.Random, 32)
	assert.NotEqual(t, first.Random, second.Random)
}

// TestE2E_CryptoUtil_Hash returns the digest under the default and a named
// hash.
func TestE2E_CryptoUtil_Hash(t *testing.T) {
	f := newCryptoUtilE2E(t)
	data := []byte("message")

	resp, err := f.tr.Hash(systemCallerCtx(), &transport.HashRequest{Data: data})
	require.NoError(t, err)
	want256 := sha256.Sum256(data)
	assert.Equal(t, want256[:], resp.Digest)
	assert.Equal(t, "SHA-256", resp.Hash)

	resp, err = f.tr.Hash(systemCallerCtx(), &transport.HashRequest{Data: data, Hash: "SHA-512"})
	require.NoError(t, err)
	want512 := sha512.Sum512(data)
	assert.Equal(t, want512[:], resp.Digest)
	assert.Equal(t, "SHA-512", resp.Hash)
}

// refusal adapts a Transport method to a call that keeps only its error.
func refusal[Req, Resp any](call func(context.Context, *Req) (*Resp, error), req *Req) func(context.Context) error {
	return func(ctx context.Context) error {
		_, err := call(ctx, req)
		return err
	}
}

// TestE2E_CryptoUtil_RefusalCodes pins the *RPCError a client receives for
// each kind of bad input.
func TestE2E_CryptoUtil_RefusalCodes(t *testing.T) {
	f := newCryptoUtilE2E(t)
	tr := f.tr

	tests := []struct {
		name     string
		call     func(context.Context) error
		code     int
		wireCode qrdbsdk.MCPCode
		message  string
	}{
		// The derived tool answers a missing source as an unknown key, where
		// the xkms.rewrap dispatcher answers "key_id is required".
		{"rewrap without source", refusal(tr.Rewrap, &transport.RewrapRequest{TargetKeyID: "aead"}), sdkssh.JSONRPCCodeNotFound, qrdbsdk.MCPCodeNotFound, "key not found"},
		{"empty encrypt batch", refusal(tr.EncryptBatch, &transport.EncryptBatchRequest{Backend: "software", KeyID: "aead"}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "batch has 0 items"},
		{"oversized encrypt batch", refusal(tr.EncryptBatch, &transport.EncryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: make([]transport.EncryptBatchItem, transport.MaxBatchItems+1),
		}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "batch has 101 items"},
		{"empty decrypt batch", refusal(tr.DecryptBatch, &transport.DecryptBatchRequest{Backend: "software", KeyID: "aead"}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "batch has 0 items"},
		{"oversized decrypt batch", refusal(tr.DecryptBatch, &transport.DecryptBatchRequest{
			Backend: "software", KeyID: "aead", Items: make([]transport.DecryptBatchItem, transport.MaxBatchItems+1),
		}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "batch has 101 items"},
		{"data key size", refusal(tr.GenerateDataKey, &transport.GenerateDataKeyRequest{Backend: "software", KeyID: "aead", KeySize: 20}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "data key size 20"},
		{"wrapped data key size", refusal(tr.GenerateWrappedDataKey, &transport.GenerateDataKeyRequest{Backend: "software", KeyID: "aead", KeySize: 20}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "data key size 20"},
		{"hmac hash", refusal(tr.GenerateHMAC, &transport.GenerateHMACRequest{Backend: "software", KeyID: "aead", Hash: "WHIRLPOOL"}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "WHIRLPOOL"},
		{"verify hmac hash", refusal(tr.VerifyHMAC, &transport.VerifyHMACRequest{Backend: "software", KeyID: "aead", Hash: "WHIRLPOOL"}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "WHIRLPOOL"},
		{"zero random length", refusal(tr.GenerateRandom, &transport.GenerateRandomRequest{}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "random length 0"},
		{"oversized random length", refusal(tr.GenerateRandom, &transport.GenerateRandomRequest{Length: transport.MaxRandomBytes + 1}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "random length 1025"},
		{"digest hash", refusal(tr.Hash, &transport.HashRequest{Hash: "WHIRLPOOL"}), xkmsmcp.ErrCodeInvalidParams, qrdbsdk.MCPCodeInvalidArgument, "WHIRLPOOL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rpcErr *RPCError
			require.ErrorAs(t, tt.call(systemCallerCtx()), &rpcErr)
			assert.Equal(t, tt.code, rpcErr.Code, rpcErr.Message)
			assert.Equal(t, tt.wireCode, rpcErr.WireCode, rpcErr.Message)
			assert.Contains(t, rpcErr.Message, tt.message)
		})
	}
}
