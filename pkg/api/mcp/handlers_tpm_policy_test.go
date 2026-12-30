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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmpolicytest"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// newTPMPolicyMCP returns a Server whose XKMSService has a TPM policy service
// without a TPM, and that policy service.
func newTPMPolicyMCP(t *testing.T, opts ...tpmpolicytest.Option) (*Server, *tpmpolicy.Service) {
	t.Helper()
	server := createTestServer(t)
	policies, _ := tpmpolicytest.NewOffline(t, opts...)
	server.xkmsService.SetTPMPolicyService(policies)
	return server, policies
}

// invokeTPM calls method as a caller of tenant and decodes its result into
// out.
func invokeTPM(t *testing.T, s *Server, tenant, method, params string, out any) error {
	t.Helper()
	result, err := s.InvokeMethod(platformScopeMCPCtx(tenant), method, json.RawMessage(params))
	if err != nil {
		return err
	}
	raw, err := json.Marshal(result)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, out))
	return nil
}

// TestTPMPolicyTools_ServeTheCallersTenant proves the tools reach the policy
// service in the caller's tenant.
func TestTPMPolicyTools_ServeTheCallersTenant(t *testing.T) {
	s, policies := newTPMPolicyMCP(t)
	require.NoError(t, policies.Assign(context.Background(), "acme", tpmpolicy.ObjectKey, "signer", "", nil))

	var list transport.TPMPolicyListResponse
	require.NoError(t, invokeTPM(t, s, "acme", "tpm.policy.list", `{}`, &list))
	assert.Empty(t, list.Policies)

	var obj transport.TPMObjectPolicyResponse
	require.NoError(t, invokeTPM(t, s, "acme", "tpm.object.policy", `{"key_id":"signer"}`, &obj))
	assert.Equal(t, "key/signer", obj.ObjectID)

	var objects transport.TPMPolicyObjectsResponse
	require.NoError(t, invokeTPM(t, s, "acme", "tpm.policy.objects", `{"name":"platform"}`, &objects))
	assert.Equal(t, []string{"key/signer"}, objects.Objects)

	var mode transport.TenantTPMModeResponse
	require.NoError(t, invokeTPM(t, s, qrdbsdk.SystemTenantID, "xkms.setTenantTPMMode", `{"tenant_id":"globex","mode":"none"}`, &mode))
	assert.Equal(t, "none", mode.Mode)
	require.NoError(t, invokeTPM(t, s, qrdbsdk.SystemTenantID, "xkms.getTenantTPMMode", `{"tenant_id":"globex"}`, &mode))
	assert.Equal(t, "none", mode.Mode)
}

// TestTPMPolicyTools_MapErrors proves the service's errors reach the wire
// with the codes apierrors.TPMPolicyClassOf assigns.
func TestTPMPolicyTools_MapErrors(t *testing.T) {
	s, _ := newTPMPolicyMCP(t)
	tests := []struct {
		name, tenant, method, params string
		code                         int
	}{
		{"unknown object", "acme", "tpm.object.policy", `{"key_id":"missing"}`, sdkssh.JSONRPCCodeNotFound},
		{"invalid bank", "acme", "tpm.policy.create", `{"name":"boot","branches":[{"conditions":[{"type":"pcr","bank":"md5","pcrs":[7]}]}]}`, ErrCodeInvalidParams},
		{"no branches", "acme", "tpm.policy.create", `{"name":"boot"}`, ErrCodeInvalidParams},
		{"bad locality", "acme", "tpm.policy.create", `{"name":"boot","branches":[{"conditions":[{"type":"locality","localities":[5]}]}]}`, ErrCodeInvalidParams},
		{"description on the platform policy", "acme", "tpm.policy.setDescription", `{"name":"platform","description":"d"}`, ErrCodeInvalidParams},
		{"another tenant", "acme", "tpm.policy.list", `{"tenant_id":"globex"}`, sdkssh.JSONRPCCodeNotFound},
		{"tenant mode is system scope", "acme", "xkms.getTenantTPMMode", `{"tenant_id":"acme"}`, sdkssh.JSONRPCCodeNotFound},
		{"missing tenant id", qrdbsdk.SystemTenantID, "xkms.tenantVTPMStatus", `{}`, ErrCodeInvalidParams},
		{"invalid mode", qrdbsdk.SystemTenantID, "xkms.setTenantTPMMode", `{"tenant_id":"acme","mode":"cloud"}`, ErrCodeInvalidParams},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out map[string]any
			err := invokeTPM(t, s, tt.tenant, tt.method, tt.params, &out)
			var keyErr *KeyOpError
			require.ErrorAs(t, err, &keyErr)
			assert.Equal(t, tt.code, keyErr.Code, "%v", err)
		})
	}
}

// TestTPMPolicyTools_NoIdentityIsUnauthorized proves a call with no caller
// bound is answered with the unauthorized code, not served in any tenant.
func TestTPMPolicyTools_NoIdentityIsUnauthorized(t *testing.T) {
	s, _ := newTPMPolicyMCP(t)
	_, err := s.InvokeMethod(context.Background(), "tpm.policy.list", json.RawMessage(`{}`))
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, ErrCodeUnauthorized, keyErr.Code, "%v", err)
}

// TestTPMPolicyTools_CarryBranchAndReferenceValues proves tpm.policy.update
// hands the branch and its reference values to the service: each
// combination draws the service's own answer, which a dropped field would
// change (an update without a branch and its signed reference values is
// refused, invalid params). The offline service has no reference
// signer, so signed values stop at the error REST answers 409 for; MCP
// renders that precondition class as an internal error, so the test tells
// the two internal answers apart by their cause.
func TestTPMPolicyTools_CarryBranchAndReferenceValues(t *testing.T) {
	s, _ := newTPMPolicyMCP(t)
	tests := []struct {
		name, params, cause string
		code                int
	}{
		{"branch without reference values", `{"name":"boot","branch":"next"}`, "", ErrCodeInvalidParams},
		{"reference values without a branch", `{"name":"boot","reference_values":"0oRDoQEm"}`, "", ErrCodeInvalidParams},
		{"branch and reference values without a signer", `{"name":"boot","branch":"next","reference_values":"0oRDoQEm"}`, "no reference-value signer", ErrCodeInternalError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out map[string]any
			err := invokeTPM(t, s, "acme", "tpm.policy.update", tt.params, &out)
			var keyErr *KeyOpError
			require.ErrorAs(t, err, &keyErr)
			assert.Equal(t, tt.code, keyErr.Code, "%v", err)
			if tt.cause != "" {
				assert.ErrorContains(t, err, tt.cause)
			}
		})
	}
}

// TestTPMPolicyTools_ModeNoneRefusesASignedUpdate proves tpm.policy.update
// acts in the caller's own scope: with a reference signer configured, a
// signed named-branch update and a re-approval of a tenant whose TPM mode is
// none are both refused for that mode.
func TestTPMPolicyTools_ModeNoneRefusesASignedUpdate(t *testing.T) {
	s, _ := newTPMPolicyMCP(t, tpmpolicytest.WithReferenceSigner(t))
	var mode map[string]any
	require.NoError(t, invokeTPM(t, s, qrdbsdk.SystemTenantID, "xkms.setTenantTPMMode", `{"tenant_id":"initech","mode":"none"}`, &mode))

	for name, params := range map[string]string{
		"signed branch update": `{"name":"boot","branch":"next","reference_values":"0oRDoQEm"}`,
		"re-approval":          `{"name":"boot"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var out map[string]any
			err := invokeTPM(t, s, "initech", "tpm.policy.update", params, &out)
			require.Error(t, err)
			assert.ErrorContains(t, err, tpmpolicy.ErrTPMModeNone.Error())
			assert.NotContains(t, err.Error(), tpmpolicy.ErrNoReferenceSigner.Error())
		})
	}
}

// TestTPMPolicyTools_WithoutTheService proves the tools answer "not
// configured" on a server with no TPM policy service.
func TestTPMPolicyTools_WithoutTheService(t *testing.T) {
	s := createTestServer(t)
	var out map[string]any
	err := invokeTPM(t, s, qrdbsdk.SystemTenantID, "tpm.policy.delete", `{"name":"boot"}`, &out)
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, ErrCodeServiceUnavailable, keyErr.Code)
}
