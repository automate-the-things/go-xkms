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

	mcpclient "github.com/mark3labs/mcp-go/client"
	mcptransport "github.com/mark3labs/mcp-go/client/transport"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// setKeySafetyTool is the tool a client of the server calls to set a key's
// usage limits. It is spelled out, so a change of the derived name fails here.
const setKeySafetyTool = "xkms_v1_KeystoreService_SetKeySafety"

// recordedToolCall is the name and the arguments of one tools/call request,
// decoded from the JSON that goes over the wire.
type recordedToolCall struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

// toolCallRecorder is an MCP session transport that notes each tool call made
// through it. The tests call it from one goroutine.
type toolCallRecorder struct {
	mcptransport.Interface
	calls []recordedToolCall
}

// tools returns the names of the tools called, in order.
func (r *toolCallRecorder) tools() []string {
	names := make([]string, 0, len(r.calls))
	for _, call := range r.calls {
		names = append(names, call.Name)
	}
	return names
}

// SendRequest notes the tool a tools/call request names and the arguments it
// carries, and sends it on.
func (r *toolCallRecorder) SendRequest(ctx context.Context, req mcptransport.JSONRPCRequest) (*mcptransport.JSONRPCResponse, error) {
	if req.Method == string(mcpgo.MethodToolsCall) {
		params, err := json.Marshal(req.Params)
		if err != nil {
			return nil, err
		}
		var call recordedToolCall
		if err := json.Unmarshal(params, &call); err != nil {
			return nil, err
		}
		r.calls = append(r.calls, call)
	}
	return r.Interface.SendRequest(ctx, req)
}

// connectWithSafetyKey returns a Transport on the end to end server, whose
// service has a key policy store and the AES-256-GCM key "aead" made through
// that Transport, and the recorder of the tools called after that.
func connectWithSafetyKey(t *testing.T) (*Transport, *xkms.XKMSService, *toolCallRecorder) {
	t.Helper()
	backend, registry := newE2EBackendWithBarrier(t)
	svc, err := xkms.Get()
	require.NoError(t, err)
	store, err := keypolicy.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyPolicyStore(store)
	svc.SetKeyUseAuditLogger(&audittest.Recorder{})

	tr := connectInProcessToModule(t, backend, registry)
	_, err = tr.GenerateKey(context.Background(), &transport.GenerateKeyRequest{KeyID: "aead", Backend: "software", KeyType: "encryption", Algorithm: "aes-256-gcm"})
	require.NoError(t, err)

	session, ok := tr.core.Conn().(*mcpclient.Client)
	require.True(t, ok)
	recorder := &toolCallRecorder{Interface: session.GetTransport()}
	tr.core = mcptool.NewClientWithSession(tr.config, mcpclient.NewClient(recorder, mcpclient.WithSession()), mcptool.WithErrorClassifier(classifyWireCode))
	return tr, svc, recorder
}

// storedSafety returns the usage limits the policy store holds for "aead".
func storedSafety(t *testing.T, svc *xkms.XKMSService) *keypolicy.Safety {
	t.Helper()
	rec, found, err := svc.KeyPolicyStore().Load(context.Background(), "", "software", "aead")
	require.NoError(t, err)
	require.True(t, found)
	require.NotNil(t, rec.Safety)
	return rec.Safety
}

// TestE2E_RotateAtPercentIsStored proves rotate_at_percent reaches the key's
// stored limits unchanged through the derived SetKeySafety tool, a zero
// included, which resets the threshold stored before it. Both uint64 limits go
// out as decimal strings, the form protojson gives a uint64.
func TestE2E_RotateAtPercentIsStored(t *testing.T) {
	tr, svc, recorder := connectWithSafetyKey(t)
	ctx := context.Background()
	const earlierPercent = 42 // no case sends it

	for name, percent := range map[string]int32{"lowest": 1, "between": 85, "highest": 100, "absent": 0} {
		t.Run(name, func(t *testing.T) {
			_, err := tr.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, RotateAtPercent: earlierPercent})
			require.NoError(t, err)
			require.Equal(t, int32(earlierPercent), storedSafety(t, svc).RotateAtPercent)

			recorder.calls = nil
			_, err = tr.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: percent})
			require.NoError(t, err)
			require.Equal(t, []string{setKeySafetyTool}, recorder.tools())
			assert.Equal(t, "100", recorder.calls[0].Arguments["maxOperations"])
			assert.Equal(t, "4096", recorder.calls[0].Arguments["maxBytes"])
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, MaxBytes: 4096, WarningPercent: 70, RotateAtPercent: percent}, storedSafety(t, svc))
		})
	}
}

// TestE2E_RotateAtPercentOutOfRangeIsInvalidArgument proves the derived
// SetKeySafety tool refuses a rotate_at_percent outside 0 to 100 with an
// invalid argument error that names the field, and leaves the stored limits
// as they were.
func TestE2E_RotateAtPercentOutOfRangeIsInvalidArgument(t *testing.T) {
	tr, svc, recorder := connectWithSafetyKey(t)
	ctx := context.Background()
	_, err := tr.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 100, RotateAtPercent: 90})
	require.NoError(t, err)

	for name, percent := range map[string]int32{"over 100": 101, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			recorder.calls = nil
			_, err := tr.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 50, RotateAtPercent: percent})
			var rpcErr *RPCError
			require.ErrorAs(t, err, &rpcErr)
			assert.Equal(t, qrdbsdk.MCPCodeInvalidArgument, rpcErr.WireCode)
			assert.Equal(t, xkmsmcp.ErrCodeInvalidParams, rpcErr.Code)
			assert.Contains(t, rpcErr.Message, "rotate_at_percent")
			assert.Equal(t, []string{setKeySafetyTool}, recorder.tools())
			assert.Equal(t, &keypolicy.Safety{MaxOperations: 100, RotateAtPercent: 90}, storedSafety(t, svc))
		})
	}
}
