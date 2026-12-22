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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestSign_CarriesTheCheckedVersionAndScheme checks finding #3468: the
// client sends SignRequest.KeyVersion and SignatureAlgorithm in the sign
// params under the names the server's SignParams reads, so the service can
// refuse a version or scheme the caller did not check before it signs.
func TestSign_CarriesTheCheckedVersionAndScheme(t *testing.T) {
	var params *pb.SignRequest
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		switch req.Method {
		case "health":
			d, _ := json.Marshal(map[string]string{"status": "ok", "version": "1.0.0"})
			return jsonrpcResponse{Result: d}
		case "Sign":
			var p pb.SignRequest
			if err := protoParams(req, &p); err != nil {
				t.Errorf("sign params: %v", err)
			}
			params = &p
			return protoResult(&pb.SignResponse{Signature: []byte("sig")})
		}
		d, _ := json.Marshal(map[string]string{})
		return jsonrpcResponse{Result: d}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	_, err := tr.Sign(context.Background(), &transport.SignRequest{
		KeyID: "k1", Backend: "software", Data: []byte("d"), KeyVersion: 2, SignatureAlgorithm: "ECDSA-SHA256",
	})
	require.NoError(t, err)
	require.NotNil(t, params)
	assert.Equal(t, uint32(2), params.GetKeyVersion())
	assert.Equal(t, "ECDSA-SHA256", params.GetSignatureAlgorithm())
}
