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

package mcp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// wrappingKeyDER returns a DER-encoded PKIX public key, the encoding
// transport.WrapKeyRequest.WrappingPublicKey and UnwrapKeyRequest carry.
func wrappingKeyDER(t *testing.T) []byte {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return der
}

// captureParams runs fn against a mock MCP server and returns the raw params
// JSON the transport put on the wire.
func captureParams(t *testing.T, result proto.Message, fn func(tr *Transport) error) json.RawMessage {
	t.Helper()

	var captured json.RawMessage
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			data, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: data}
		}
		captured = req.Params
		return protoResult(result)
	})
	defer cleanup()

	tr := connectToMockServer(t, addr)
	defer tr.Close()

	require.NoError(t, fn(tr))
	require.NotEmpty(t, captured, "no params reached the server")
	return captured
}

// TestWrapKey_ParamsReachTheHandlerStruct is the regression for the WrapKey
// half of go-xkms#255. Transport.WrapKey marshalled a transport.WrapKeyRequest,
// whose wrapping key is "wrapping_public_key" holding DER bytes, while the
// handler decodes xkmsmcp.WrapKeyParams, whose field is
// "wrapping_public_key_pem" holding PEM text. WrappingPublicKeyPEM was
// therefore always "", and handleWrapKey refuses with "invalid wrapping public
// key PEM". Backend and KeySpec were dropped with it.
func TestWrapKey_ParamsReachTheHandlerStruct(t *testing.T) {
	der := wrappingKeyDER(t)
	material := []byte{0x01, 0x02, 0x03, 0x04}

	raw := captureParams(t, &pb.WrapKeyResponse{WrappedKey: []byte("w")}, func(tr *Transport) error {
		_, err := tr.WrapKey(context.Background(), &transport.WrapKeyRequest{
			Backend:           "software",
			KeyMaterial:       material,
			Algorithm:         "RSAES_OAEP_SHA_256",
			WrappingPublicKey: der,
			ImportToken:       []byte("token"),
			KeySpec:           "RSA_2048",
		})
		return err
	})

	var params pb.WrapKeyRequest
	require.NoError(t, protojson.Unmarshal(raw, &params))

	assert.Equal(t, der, params.GetWrappingPublicKey(), "the DER wrapping key must reach the handler")
	assert.Equal(t, material, params.GetKeyMaterial())
	assert.Equal(t, "RSAES_OAEP_SHA_256", params.GetAlgorithm())
	assert.Equal(t, []byte("token"), params.GetImportToken())
	assert.Equal(t, "software", params.GetBackend(), "backend must reach the handler so it does not silently use the default")
	assert.Equal(t, "RSA_2048", params.GetKeySpec(), "key_spec is load-bearing for key-spec aware backends such as AWS KMS")
}

// TestUnwrapKey_ParamsReachTheHandlerStruct is the regression for the
// UnwrapKey half of go-xkms#255 -- character for character the go-xkms#159
// bug: the request names the material "wrapped_key_material", the params name
// it "wrapped_key", so WrappedKey arrived nil on every call and the handler
// refuses with "wrapped_key is required".
func TestUnwrapKey_ParamsReachTheHandlerStruct(t *testing.T) {
	der := wrappingKeyDER(t)
	wrappedMaterial := []byte{0xAA, 0xBB, 0xCC}

	raw := captureParams(t, &pb.UnwrapKeyResponse{KeyMaterial: []byte("k")}, func(tr *Transport) error {
		_, err := tr.UnwrapKey(context.Background(), &transport.UnwrapKeyRequest{
			Backend:            "software",
			WrappedKeyMaterial: wrappedMaterial,
			Algorithm:          "RSAES_OAEP_SHA_256",
			ImportToken:        []byte("token"),
			WrappingPublicKey:  der,
			KeySpec:            "RSA_2048",
			Metadata:           map[string]string{"origin": "test"},
		})
		return err
	})

	var params pb.UnwrapKeyRequest
	require.NoError(t, protojson.Unmarshal(raw, &params))

	assert.Equal(t, wrappedMaterial, params.GetWrappedKey(),
		"the wrapped key material must reach the handler; this is the go-xkms#159 bug repeated")
	assert.Equal(t, der, params.GetWrappingPublicKey())
	assert.Equal(t, "RSAES_OAEP_SHA_256", params.GetAlgorithm())
	assert.Equal(t, []byte("token"), params.GetImportToken())
	assert.Equal(t, map[string]string{"origin": "test"}, params.GetMetadata())
	assert.Equal(t, "software", params.GetBackend())
	assert.Equal(t, "RSA_2048", params.GetKeySpec())
}

// TestExportKey_ParamsReachTheHandlerStruct covers the one op the audit found
// already sound, so that a later edit cannot quietly break it.
func TestExportKey_ParamsReachTheHandlerStruct(t *testing.T) {
	raw := captureParams(t, &pb.ExportKeyResponse{WrappedKey: []byte("w")}, func(tr *Transport) error {
		_, err := tr.ExportKey(context.Background(), &transport.ExportKeyRequest{
			Backend:   "software",
			KeyID:     "exported.example",
			Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})

	var params pb.ExportKeyRequest
	require.NoError(t, protojson.Unmarshal(raw, &params))

	assert.Equal(t, "software", params.GetBackend())
	assert.Equal(t, "exported.example", params.GetKeyId())
	assert.Equal(t, "RSAES_OAEP_SHA_256", params.GetWrappingAlgorithm())
}

// TestCopyKey_ParamsReachTheHandlerStruct covers copy. Every field the request
// can express must survive; the two the params struct has and the request does
// not (hash, aes_key_size) are go-xkms#155 and are not addressed here.
// KeyType, KeySize and Curve used to be among those fields too; they were
// removed from both structs because the service ignores them outright
// (go-xkms#1223), so there is nothing left for this test to assert about them.
func TestCopyKey_ParamsReachTheHandlerStruct(t *testing.T) {
	raw := captureParams(t, &pb.CopyKeyResponse{Success: true}, func(tr *Transport) error {
		_, err := tr.CopyKey(context.Background(), &transport.CopyKeyRequest{
			SourceBackend: "software",
			SourceKeyID:   "src.example",
			DestBackend:   "pkcs11",
			DestKeyID:     "dst.example",
			Algorithm:     "RSAES_OAEP_SHA_256",
		})
		return err
	})

	var params pb.CopyKeyRequest
	require.NoError(t, protojson.Unmarshal(raw, &params))

	assert.Equal(t, "software", params.GetSourceBackend())
	assert.Equal(t, "src.example", params.GetSourceKeyId())
	assert.Equal(t, "pkcs11", params.GetDestBackend())
	assert.Equal(t, "dst.example", params.GetDestKeyId())
	assert.Equal(t, "RSAES_OAEP_SHA_256", params.GetWrappingAlgorithm())
}

// TestWrapKey_ResultCarriesTheCiphertext pins the response side of wrapKey:
// the derived tool answers with the WrapKeyResponse message ("wrapped_key"),
// the transport response field is "wrapped_key_material". Decoding the one
// into the other directly succeeds with empty material, and xkmsctl then
// writes a wrapped file with no ciphertext.
func TestWrapKey_ResultCarriesTheCiphertext(t *testing.T) {
	var resp *transport.WrapKeyResponse
	captureParams(t, &pb.WrapKeyResponse{
		WrappedKey:  []byte("ciphertext"),
		Algorithm:   "RSAES_OAEP_SHA_256",
		ImportToken: []byte("token"),
		Metadata:    map[string]string{"k": "v"},
	}, func(tr *Transport) error {
		var err error
		resp, err = tr.WrapKey(context.Background(), &transport.WrapKeyRequest{
			Backend:           "software",
			KeyMaterial:       []byte{0x01},
			Algorithm:         "RSAES_OAEP_SHA_256",
			WrappingPublicKey: wrappingKeyDER(t),
		})
		return err
	})

	require.NotNil(t, resp)
	assert.Equal(t, []byte("ciphertext"), resp.WrappedKeyMaterial)
	assert.Equal(t, "RSAES_OAEP_SHA_256", resp.Algorithm)
	assert.Equal(t, []byte("token"), resp.ImportToken)
	assert.Equal(t, map[string]string{"k": "v"}, resp.Metadata)
}

// TestExportKey_ResultCarriesTheCiphertext is the exportKey counterpart of
// TestWrapKey_ResultCarriesTheCiphertext.
func TestExportKey_ResultCarriesTheCiphertext(t *testing.T) {
	var resp *transport.ExportKeyResponse
	captureParams(t, &pb.ExportKeyResponse{
		WrappedKey:  []byte("ciphertext"),
		Algorithm:   "RSAES_OAEP_SHA_256",
		ImportToken: []byte("token"),
		Metadata:    map[string]string{"k": "v"},
	}, func(tr *Transport) error {
		var err error
		resp, err = tr.ExportKey(context.Background(), &transport.ExportKeyRequest{
			Backend:   "software",
			KeyID:     "exported.example",
			Algorithm: "RSAES_OAEP_SHA_256",
		})
		return err
	})

	require.NotNil(t, resp)
	assert.Equal(t, "exported.example", resp.KeyID)
	assert.Equal(t, []byte("ciphertext"), resp.WrappedKeyMaterial)
	assert.Equal(t, "RSAES_OAEP_SHA_256", resp.Algorithm)
	assert.Equal(t, []byte("token"), resp.ImportToken)
	assert.Equal(t, map[string]string{"k": "v"}, resp.Metadata)
}
