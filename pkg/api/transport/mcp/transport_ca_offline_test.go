// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// newOfflineRootMCPServer answers the offline root RPCs the way xkmsd's
// derived KeystoreService tools do (xkms_v1_KeystoreService_<Rpc>, the
// messages in protojson): the list with one waiting child, the import with
// the CA it completed, recording the certificate into imported; a
// certificate "refused" is invalid argument, as the server maps
// ca.ErrIssuedCARefused.
func newOfflineRootMCPServer(t *testing.T, imported *[]byte) *Transport {
	t.Helper()
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		var result interface{}
		switch req.Method {
		case "health":
			result = map[string]string{"status": "ok"}
		case "OfflineSigningRequests":
			return protoResult(&pb.OfflineSigningRequestsResponse{
				Requests: []*pb.OfflineSigningRequest{{CommonName: "Issuing CA", CsrPem: []byte("csr")}},
				Awaiting: []string{"Issuing CA"},
			})
		case "ImportIssuedCA":
			var params pb.ImportIssuedCARequest
			require.NoError(t, protojson.Unmarshal(req.Params, &params))
			if string(params.GetCertificatePem()) == "refused" {
				return jsonrpcResponse{ErrorText: "issued CA certificate refused: wrong issuer", Envelope: qrdbsdk.MCPCodeInvalidArgument}
			}
			*imported = params.GetCertificatePem()
			return protoResult(&pb.ImportIssuedCAResponse{CommonName: "Issuing CA"})
		default:
			return jsonrpcResponse{ErrorText: "unexpected method " + req.Method, Envelope: qrdbsdk.MCPCodeUnimplemented}
		}
		data, err := json.Marshal(result)
		require.NoError(t, err)
		return jsonrpcResponse{Result: data}
	})
	t.Cleanup(cleanup)
	tr := connectToMockServer(t, addr)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

// TestOfflineRoot_Parity proves the MCP client calls the server's offline
// root methods, reads every field of their results, sends the certificate,
// refuses a nil import request, and returns the server's refusal as an error.
func TestOfflineRoot_Parity(t *testing.T) {
	var imported []byte
	tr := newOfflineRootMCPServer(t, &imported)
	ctx := context.Background()

	list, err := tr.OfflineSigningRequests(ctx, &transport.OfflineSigningRequestsRequest{})
	require.NoError(t, err)
	assert.Equal(t, []transport.OfflineSigningRequest{{CommonName: "Issuing CA", CSRPEM: []byte("csr")}}, list.Requests)
	assert.Equal(t, []string{"Issuing CA"}, list.Awaiting)

	imp, err := tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("cert")})
	require.NoError(t, err)
	assert.Equal(t, "Issuing CA", imp.CommonName)
	assert.Empty(t, imp.Awaiting)
	assert.Equal(t, []byte("cert"), imported)

	_, err = tr.ImportIssuedCA(ctx, nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)

	_, err = tr.ImportIssuedCA(ctx, &transport.ImportIssuedCARequest{CertificatePEM: []byte("refused")})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "wrong issuer")
}
