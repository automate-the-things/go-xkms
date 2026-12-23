// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// wireCase is one Transport verb together with the server tool it must
// reach and the params it must send there.
type wireCase struct {
	name   string
	method string
	params any
	call   func(ctx context.Context, tr *Transport) error
}

// tenantParams is the params object every tenant-scoped verb sends.
var tenantParams = map[string]string{"tenant_id": "acme"}

// errOf drops a verb's result so every case shares one call signature.
func errOf[T any](_ T, err error) error { return err }

// wireCases lists the verbs whose routing and error propagation are pinned
// here; each entry names the exact server tool the server registers.
func wireCases() []wireCase {
	keyVersion := &transport.KeyVersionRequest{Backend: "software", KeyID: "signer", Version: 2}
	allVersions := &transport.AllKeyVersionsRequest{Backend: "software", KeyID: "signer"}
	policy := &transport.TPMPolicyRequest{Name: "boot", TenantID: "acme"}
	update := &transport.TPMPolicyUpdateRequest{Name: "boot", TenantID: "acme", Branch: "next", ReferenceValues: []byte{0xd2, 0x84}}
	oidcRef := &transport.OIDCCredentialRef{Owner: "alice"}
	return []wireCase{
		{"Algorithms", "xkms.algorithms", nil, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.Algorithms(ctx))
		}},
		{"IssueLAKCertificate", "IssueLAKCertificate", &transport.IssueLAKCertificateRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.IssueLAKCertificate(ctx, &transport.IssueLAKCertificateRequest{}))
		}},
		{"ListPIVSlots", "ListPIVSlots", &transport.ListPIVSlotsRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.ListPIVSlots(ctx, &transport.ListPIVSlotsRequest{}))
		}},
		{"EnableKeyVersion", "EnableKeyVersion", keyVersion, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.EnableKeyVersion(ctx, keyVersion))
		}},
		{"DisableKeyVersion", "DisableKeyVersion", keyVersion, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.DisableKeyVersion(ctx, keyVersion))
		}},
		{"RetireKeyVersion", "RetireKeyVersion", keyVersion, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.RetireKeyVersion(ctx, keyVersion))
		}},
		{"EnableAllKeyVersions", "EnableAllKeyVersions", allVersions, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.EnableAllKeyVersions(ctx, allVersions))
		}},
		{"DisableAllKeyVersions", "DisableAllKeyVersions", allVersions, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.DisableAllKeyVersions(ctx, allVersions))
		}},
		{"TPMPolicyCreate", "TPMPolicyCreate", &transport.TPMPolicyCreateRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyCreate(ctx, &transport.TPMPolicyCreateRequest{}))
		}},
		{"TPMPolicyGet", "TPMPolicyGet", policy, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyGet(ctx, policy))
		}},
		{"TPMPolicyList", "TPMPolicyList", &transport.TPMPolicyListRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyList(ctx, &transport.TPMPolicyListRequest{}))
		}},
		{"TPMPolicyUpdate", "TPMPolicyUpdate", update, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyUpdate(ctx, update))
		}},
		{"TPMPolicyRevoke", "TPMPolicyRevoke", policy, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyRevoke(ctx, policy))
		}},
		{"TPMPolicyVerify", "TPMPolicyVerify", policy, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyVerify(ctx, policy))
		}},
		{"TPMPolicyDelete", "TPMPolicyDelete", &transport.TPMPolicyDeleteRequest{}, func(ctx context.Context, tr *Transport) error {
			return tr.TPMPolicyDelete(ctx, &transport.TPMPolicyDeleteRequest{})
		}},
		{"TPMPolicyObjects", "TPMPolicyObjects", policy, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyObjects(ctx, policy))
		}},
		{"TPMPolicySetAutoUnseal", "TPMPolicySetAutoUnseal", &transport.TPMPolicyAutoUnsealRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicySetAutoUnseal(ctx, &transport.TPMPolicyAutoUnsealRequest{}))
		}},
		{"TPMPolicySetDescription", "TPMPolicySetDescription", &transport.TPMPolicyDescriptionRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicySetDescription(ctx, &transport.TPMPolicyDescriptionRequest{}))
		}},
		{"TPMObjectPolicy", "TPMObjectPolicy", &transport.TPMObjectPolicyRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMObjectPolicy(ctx, &transport.TPMObjectPolicyRequest{}))
		}},
		{"TPMPolicyRotateAuthority", "TPMPolicyRotateAuthority", &transport.TPMAuthorityRotateRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TPMPolicyRotateAuthority(ctx, &transport.TPMAuthorityRotateRequest{}))
		}},
		{"GetTenantTPMMode", "GetTenantTPMMode", tenantParams, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.GetTenantTPMMode(ctx, "acme"))
		}},
		{"SetTenantTPMMode", "SetTenantTPMMode", &transport.SetTenantTPMModeRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.SetTenantTPMMode(ctx, &transport.SetTenantTPMModeRequest{}))
		}},
		{"TenantVTPMStatus", "TenantVTPMStatus", tenantParams, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TenantVTPMStatus(ctx, "acme"))
		}},
		{"TenantVTPMStart", "TenantVTPMStart", tenantParams, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TenantVTPMStart(ctx, "acme"))
		}},
		{"TenantVTPMStop", "TenantVTPMStop", tenantParams, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.TenantVTPMStop(ctx, "acme"))
		}},
		{"UpdateTenantEntitlements", "UpdateTenantEntitlements", &transport.UpdateTenantEntitlementsRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.UpdateTenantEntitlements(ctx, &transport.UpdateTenantEntitlementsRequest{}))
		}},
		{"UpdateTenantQuotas", "UpdateTenantQuotas", &transport.UpdateTenantQuotasRequest{}, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.UpdateTenantQuotas(ctx, &transport.UpdateTenantQuotasRequest{}))
		}},
		{"OIDCCredentialGet", "OIDCCredentialGet", oidcRef, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.OIDCCredentialGet(ctx, oidcRef))
		}},
		{"OIDCCredentialGetAccessToken", "OIDCCredentialGetAccessToken", oidcRef, func(ctx context.Context, tr *Transport) error {
			return errOf(tr.OIDCCredentialGetAccessToken(ctx, oidcRef))
		}},
	}
}

// TestWire_VerbsReachTheirTool pins each verb's tool name and params: a
// verb sent to the wrong tool, or with a reshaped payload, fails against a
// real server even though the client compiles.
func TestWire_VerbsReachTheirTool(t *testing.T) {
	var (
		mu       sync.Mutex
		received []jsonrpcRequest
	)
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method != "health" {
			mu.Lock()
			received = append(received, req)
			mu.Unlock()
		}
		return jsonrpcResponse{Result: json.RawMessage(`{}`)}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	for _, tc := range wireCases() {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			received = nil
			mu.Unlock()

			require.NoError(t, tc.call(context.Background(), tr))

			mu.Lock()
			defer mu.Unlock()
			require.Len(t, received, 1)
			assert.Equal(t, tc.method, received[0].Method)
			if isDerivedRPC(tc.method) {
				// A KeystoreService RPC's tool takes the request message in
				// protojson; an unknown or mistyped field is refused.
				req := newMessage(t, keystoreMethod(t, tc.method).Input())
				require.NoError(t, protojson.Unmarshal(received[0].Params, req))
				return
			}
			if tc.params == nil {
				return
			}
			want, err := json.Marshal(tc.params)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), string(received[0].Params))
		})
	}
}

// TestWire_VerbsSurfaceToolErrors checks every verb hands the server's
// classified error back as an *RPCError instead of a zero-valued result.
func TestWire_VerbsSurfaceToolErrors(t *testing.T) {
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		if req.Method == "health" {
			return jsonrpcResponse{Result: json.RawMessage(`{"status":"ok"}`)}
		}
		return jsonrpcResponse{ErrorText: "no such object", Envelope: qrdbsdk.MCPCodeNotFound}
	})
	defer cleanup()
	tr := connectToMockServer(t, addr)
	defer tr.Close()

	for _, tc := range wireCases() {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call(context.Background(), tr)
			var rpcErr *RPCError
			require.True(t, errors.As(err, &rpcErr), "got %v", err)
			assert.Equal(t, sdkssh.JSONRPCCodeNotFound, rpcErr.Code)
			assert.Equal(t, "no such object", rpcErr.Message)
		})
	}
}

// TestConnect_HealthFailureClosesSession checks a server that accepts the
// session but fails its health check leaves the transport disconnected and
// reports ErrConnectionFailed.
func TestConnect_HealthFailureClosesSession(t *testing.T) {
	addr, cleanup := startMockServer(t, func(jsonrpcRequest) jsonrpcResponse {
		return jsonrpcResponse{ErrorText: "starting up", Envelope: qrdbsdk.MCPCodeUnavailable}
	})
	defer cleanup()

	tr, err := New(transport.WithAddress(addr))
	require.NoError(t, err)

	err = tr.Connect(context.Background())
	require.ErrorIs(t, err, ErrConnectionFailed)
	assert.Contains(t, err.Error(), "starting up")
	assert.False(t, tr.IsConnected())
}

// TestInviteRegistration_ExcludedByDesign checks the invite WebAuthn
// ceremony is refused on MCP, like the other identity ceremonies.
func TestInviteRegistration_ExcludedByDesign(t *testing.T) {
	tr := &Transport{}
	_, err := tr.BeginInviteRegistration(context.Background(), &transport.BeginInviteRegistrationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
	_, err = tr.FinishInviteRegistration(context.Background(), &transport.FinishInviteRegistrationRequest{})
	assert.ErrorIs(t, err, ErrIdentityCeremonyExcluded)
}

// TestInviteRedemption_NotServedOverMCP checks the invitation lookup and PIV
// activation answer ErrInviteRedemptionExcluded without calling a tool: xkmsd
// serves neither as an MCP tool (apimodule's mcpUnservedPublicMethods). The
// transport is connected to a server that would answer both, so a call that
// still reached the wire would succeed instead.
func TestInviteRedemption_NotServedOverMCP(t *testing.T) {
	var calls atomic.Int32
	addr, cleanup := startMockServer(t, func(req jsonrpcRequest) jsonrpcResponse {
		calls.Add(1)
		return jsonrpcResponse{Result: json.RawMessage(`{"status":"ok"}`)}
	})
	defer cleanup()

	tr, err := New(transport.WithAddress(addr))
	require.NoError(t, err)
	require.NoError(t, tr.Connect(context.Background()))
	defer func() { _ = tr.Close() }()
	before := calls.Load()

	_, err = tr.GetInvite(context.Background(), &transport.GetInviteRequest{TenantID: "acme", Token: "tok"})
	assert.ErrorIs(t, err, ErrInviteRedemptionExcluded)
	_, err = tr.ActivateInvitePIV(context.Background(), &transport.ActivateInvitePIVRequest{TenantID: "acme", Token: "tok", CertPEM: "PEM"})
	assert.ErrorIs(t, err, ErrInviteRedemptionExcluded)
	assert.Equal(t, before, calls.Load(), "no tool call reaches the server")
}
