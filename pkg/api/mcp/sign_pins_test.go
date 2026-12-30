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
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestKeyVersionTools_SignRefusesStalePins checks finding #3468 over MCP:
// the key_version and signature_algorithm a caller checked reach the
// service, which refuses a version a rotation replaced, or another scheme,
// before it signs; the current version and its scheme sign.
func TestKeyVersionTools_SignRefusesStalePins(t *testing.T) {
	server := createTestServer(t)
	_, err := mcpCall(t, server.handleGenerateKey, "xkms.generateKey", GenerateKeyParams{KeyID: "k", Backend: "software", KeyType: "signing", Algorithm: "ecdsa"})
	require.NoError(t, err)
	sign := func(version uint32, scheme string) (json.RawMessage, error) {
		return invokeAs(t, server, "", "xkms.sign", SignParams{KeyID: "k", Backend: "software", Data: []byte("d"), Hash: "SHA-256", KeyVersion: version, SignatureAlgorithm: scheme})
	}
	_, err = sign(1, "ECDSA-SHA256")
	require.NoError(t, err, "the checked version and scheme sign")

	_, err = invokeAs(t, server, "", "xkms.rotateKey", RotateKeyParams{KeyID: "k", Backend: "software"})
	require.NoError(t, err)
	_, err = sign(1, "ECDSA-SHA256")
	assert.Error(t, err, "version 1 is no longer current")
	_, err = sign(2, "ECDSA-SHA384")
	assert.Error(t, err, "the request selects ECDSA-SHA256")

	raw, err := sign(2, "ECDSA-SHA256")
	require.NoError(t, err)
	var signed transport.SignResponse
	require.NoError(t, json.Unmarshal(raw, &signed))
	assert.Equal(t, uint32(2), signed.KeyVersion)
	assert.Equal(t, "SHA-256", signed.Hash, "the result names the hash the signature covers")
}
