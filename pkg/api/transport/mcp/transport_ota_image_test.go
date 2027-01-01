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
	"encoding/json"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

const otaBadBoard = "Bad--Board"

// newOTAImageMCPServer answers the OTA image-key tools go-qrdb derives: a malformed board id is invalid params, any other board
// gets a result naming its key.
func newOTAImageMCPServer(t *testing.T) *Transport {
	t.Helper()
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			d, _ := json.Marshal(map[string]string{"status": "ok"})
			return jsonrpcResponse{Result: d}
		}
		// Every OTA image-key request carries board_id as field 1.
		var params pb.OTAImageKeyRequest
		if len(req.Params) > 0 {
			require.NoError(t, protoParams(req, &params))
		}
		board := params.GetBoardId()
		if board == otaBadBoard {
			return jsonrpcResponse{ErrorText: "validation failed: invalid board id", Envelope: qrdbsdk.MCPCodeInvalidArgument}
		}
		switch req.Method {
		case "CreateOTAImageKey":
			return protoResult(&pb.GenerateKeyResponse{KeyId: "ota-image-" + board})
		case "RotateOTAImageKey":
			return protoResult(&pb.RotateKeyResponse{KeyId: "ota-image-" + board, KeyVersion: 2})
		case "ExportOTAImagePublicKey":
			return protoResult(&pb.OTAImagePublicKeyResponse{
				KeyId: "ota-image-" + board, BoardId: board, Version: 2,
				Raw: make([]byte, 64), CoseKey: []byte{0xa5},
			})
		case "SignOTAImage":
			return protoResult(&pb.OTAImageSignResponse{Signature: []byte("sig"), KeyVersion: 2})
		}
		return jsonrpcResponse{ErrorText: "unexpected method " + req.Method, Envelope: qrdbsdk.MCPCodeUnimplemented}
	})
	t.Cleanup(cleanup)
	tr := connectToMockServer(t, addr)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

func TestOTAImageKey_MCP(t *testing.T) {
	tr := newOTAImageMCPServer(t)
	ctx := context.Background()

	created, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", created.KeyID)

	rotated, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: "cm4", Data: []byte("image")})
	require.NoError(t, err)
	assert.Equal(t, []byte("sig"), signed.Signature)
	assert.Equal(t, uint32(2), signed.KeyVersion)
}

func TestOTAImageKey_MCP_ExportPublicKey(t *testing.T) {
	tr := newOTAImageMCPServer(t)

	got, err := tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", got.KeyID)
	assert.Equal(t, "cm4", got.BoardID)
	assert.Equal(t, uint32(2), got.Version)
	assert.Len(t, got.Raw, 64)
	assert.Equal(t, []byte{0xa5}, got.COSEKey)

	_, err = tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
	assert.Error(t, err)
}

func TestOTAImageKey_MCP_InvalidBoard(t *testing.T) {
	tr := newOTAImageMCPServer(t)
	ctx := context.Background()

	calls := map[string]func() error{
		"create": func() error {
			_, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"rotate": func() error {
			_, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"sign": func() error {
			_, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: otaBadBoard, Data: []byte("image")})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			var rpcErr *RPCError
			require.True(t, errors.As(err, &rpcErr), "error %T is not an RPCError", err)
			assert.Equal(t, xkmsmcp.ErrCodeInvalidParams, rpcErr.Code)
		})
	}
}

func TestOTAImageKey_MCP_PairFields(t *testing.T) {
	t.Run("values", func(t *testing.T) {
		checkOTAPairFields(t, "pq-store", 3, "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4", []byte("post-quantum-data"))
	})
	t.Run("zero values", func(t *testing.T) {
		checkOTAPairFields(t, "", 0, "", "", []byte{})
	})
}

// checkOTAPairFields sends every field of a pair, with the values given,
// and checks that each one arrives, and that each field of the answer does.
func checkOTAPairFields(t *testing.T, pqBackend string, levels uint32, lmsType, lmotsType string, pqData []byte) {
	t.Helper()
	keyRequests := make(chan *pb.OTAImageKeyRequest, 3)
	signRequests := make(chan *pb.SignOTAImageRequest, 1)
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		switch req.Method {
		case "health":
			return jsonrpcResponse{Result: json.RawMessage(`{"status":"ok"}`)}
		case "SignOTAImage":
			var params pb.SignOTAImageRequest
			if !assert.NoError(t, protoParams(req, &params)) {
				return jsonrpcResponse{ErrorText: "bad params", Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			signRequests <- &params
			return protoResult(&pb.OTAImageSignResponse{
				Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
				Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
			})
		}
		var params pb.OTAImageKeyRequest
		if !assert.NoError(t, protoParams(req, &params)) {
			return jsonrpcResponse{ErrorText: "bad params", Envelope: qrdbsdk.MCPCodeInvalidArgument}
		}
		keyRequests <- &params
		switch req.Method {
		case "CreateOTAImageKey":
			return protoResult(&pb.GenerateKeyResponse{})
		case "RotateOTAImageKey":
			return protoResult(&pb.RotateKeyResponse{})
		case "ExportOTAImagePublicKey":
			return protoResult(&pb.OTAImagePublicKeyResponse{
				KeyId: "ota-image-cm4", BoardId: "cm4", Version: 7,
				Raw: []byte("raw"), CoseKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
				PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCoseKey: []byte("post-quantum-cose-key"),
			})
		}
		return jsonrpcResponse{ErrorText: "unexpected method " + req.Method, Envelope: qrdbsdk.MCPCodeUnimplemented}
	})
	t.Cleanup(cleanup)
	tr := connectToMockServer(t, addr)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	ctx := context.Background()

	keyReq := &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HSSLevels: &levels,
		LMSType: &lmsType, LMOTSType: &lmotsType,
	}
	_, err := tr.CreateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	_, err = tr.RotateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	exported, err := tr.ExportOTAImagePublicKey(ctx, keyReq)
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImagePublicKeyResponse{
		KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
	}, exported)
	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: pqData,
	})
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, signed)

	require.Len(t, keyRequests, 3)
	for range 3 {
		got := <-keyRequests
		assert.True(t, proto.Equal(&pb.OTAImageKeyRequest{
			Backend: "software", BoardId: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
			PostQuantumBackend: &pqBackend, HssLevels: &levels,
			LmsType: &lmsType, LmotsType: &lmotsType,
		}, got), "server got %v", got)
	}
	require.Len(t, signRequests, 1)
	got := <-signRequests
	assert.True(t, proto.Equal(&pb.SignOTAImageRequest{
		Backend: "software", BoardId: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: pqData,
	}, got), "server got %v", got)
}
