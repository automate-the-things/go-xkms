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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestSignImage_RefusesRegistryCredentialsOverPlaintextHTTP(t *testing.T) {
	t.Setenv(transport.EnvAllowInsecureTransport, "")
	var signCalls atomic.Int32
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "attestation.signing_key.sign_image" {
			signCalls.Add(1)
		}
		return jsonrpcResponse{Result: json.RawMessage(`{}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	_, err := tr.SignImage(context.Background(), &transport.SignImageRequest{
		Reference: "registry.example/app:1",
		Registry:  &transport.ImageRegistryCredentials{Username: "ci", Password: types.SecretBytes(t.Name())},
	})
	require.ErrorIs(t, err, transport.ErrInsecureTransport)
	assert.Zero(t, signCalls.Load(), "registry credentials reached the server over plaintext HTTP")

	_, err = tr.SignImage(context.Background(), &transport.SignImageRequest{Reference: "registry.example/app:1"})
	require.NoError(t, err)
	assert.Equal(t, int32(1), signCalls.Load())
}
