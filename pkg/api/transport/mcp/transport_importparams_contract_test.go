// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestGetImportParameters_ParamsAndRequestAgreeOnFieldNames pins the params
// struct against the contract: every field a caller can set on the request
// has a params field of the same name, so the key type the caller declares
// is not dropped on the way to the handler.
func TestGetImportParameters_ParamsAndRequestAgreeOnFieldNames(t *testing.T) {
	requestTags := jsonTagSet(t, transport.GetImportParametersRequest{})
	paramsTags := jsonTagSet(t, xkmsmcp.GetImportParametersParams{})
	for tag := range requestTags {
		assert.Truef(t, paramsTags[tag], "transport.GetImportParametersRequest field %q has no counterpart on xkmsmcp.GetImportParametersParams", tag)
	}
	for tag := range paramsTags {
		assert.Truef(t, requestTags[tag], "params field %q has no counterpart on the request; no client of the contract can set it", tag)
	}
}

// TestGetImportParameters_KeyTypeReachesTheHandlerAndTheKeyComesBack proves
// the declared key type reaches the GetImportParameters request and the DER
// wrapping key, token, key spec and expiry in the reply come back to the
// caller.
func TestGetImportParameters_KeyTypeReachesTheHandlerAndTheKeyComesBack(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	expires := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	var captured pb.GetImportParametersRequest
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			data, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: data}
		}
		if req.Method != "GetImportParameters" {
			return jsonrpcResponse{ErrorText: "unexpected method " + req.Method}
		}
		if err := protoParams(req, &captured); err != nil {
			return jsonrpcResponse{ErrorText: err.Error()}
		}
		return protoResult(&pb.GetImportParametersResponse{
			WrappingPublicKey: der, ImportToken: []byte("tok"),
			Algorithm: "RSAES_OAEP_SHA_256", KeySpec: "ECC_NIST_P256", ExpiresAt: timestamppb.New(expires),
		})
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	resp, err := tr.GetImportParameters(context.Background(), &transport.GetImportParametersRequest{
		Backend: "software", KeyID: "k", Algorithm: "RSAES_OAEP_SHA_256", KeyType: "ecdsa", KeySize: 256, Curve: "P-256",
	})
	require.NoError(t, err)
	assert.Equal(t, "ecdsa", captured.GetKeyType(), "the declared key type must reach the handler")
	assert.Equal(t, int32(256), captured.GetKeySize())
	assert.Equal(t, "P-256", captured.GetCurve())
	assert.Equal(t, "RSAES_OAEP_SHA_256", captured.GetWrappingAlgorithm())
	assert.Equal(t, der, resp.WrappingPublicKey, "the DER wrapping key must come back unchanged")
	assert.Equal(t, []byte("tok"), resp.ImportToken)
	assert.Equal(t, "ECC_NIST_P256", resp.KeySpec)
	assert.Equal(t, expires.Format(time.RFC3339Nano), resp.ExpiresAt, "the expiry comes back in RFC 3339, the form the CLI parses")
}

// TestGetImportParameters_NilRequestRefusedBeforeTheCall proves a nil request
// is refused with the typed error and never reaches the server.
func TestGetImportParameters_NilRequestRefusedBeforeTheCall(t *testing.T) {
	var called atomic.Bool
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			data, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: data}
		}
		called.Store(true)
		return jsonrpcResponse{Result: json.RawMessage(`{}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	_, err := tr.GetImportParameters(context.Background(), nil)
	assert.ErrorIs(t, err, transport.ErrInvalidRequest)
	assert.False(t, called.Load(), "a nil request never reaches the server")
}
