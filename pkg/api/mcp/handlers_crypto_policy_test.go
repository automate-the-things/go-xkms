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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// cryptoPolicyMethods lists the crypto-policy tools with the resource:action
// pair each gates on, the same pair as its REST route and gRPC method.
var cryptoPolicyMethods = map[string]string{
	"crypto.policy.get": "crypto_policy:get",
	"crypto.policy.set": "crypto_policy:update",
}

// newCryptoPolicyMCP returns a server whose service holds an in-memory
// policy store.
func newCryptoPolicyMCP(t *testing.T) *Server {
	t.Helper()
	server := createTestServer(t)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	server.xkmsService.SetCryptoPolicyStore(store)
	server.xkmsService.SetAuditLogger(audittest.Discard{})
	return server
}

// digestPolicySet is a set request allowing digests for the measurement-log
// digest use.
func digestPolicySet(scope string, revision uint64, digests ...string) transport.CryptoPolicySetRequest {
	return transport.CryptoPolicySetRequest{
		Scope:    scope,
		Revision: revision,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
			{Use: "measurement-log-digest", Allowed: digests},
		}},
	}
}

// TestCryptoPolicyTools_RoundTrip writes and reads back both policies over
// MCP, the tenant one bound to the caller's tenant.
func TestCryptoPolicyTools_RoundTrip(t *testing.T) {
	s := newCryptoPolicyMCP(t)
	sys := qrdbsdk.SystemTenantID

	var set transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeOperator, 0, "SHA-384", "SHA-512"), &set))
	assert.Equal(t, uint64(1), set.Revision)

	require.NoError(t, invokeOIDC(t, s, "acme", "alice", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeTenant, 0, "SHA-512"), &set))
	assert.Equal(t, "acme", set.Tenant)

	var got transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, "acme", "alice", "crypto.policy.get", transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeTenant}, &got))
	require.NotNil(t, got.Policy)
	assert.Equal(t, []string{"SHA-512"}, got.Policy.Uses[0].Allowed)

	require.NoError(t, invokeOIDC(t, s, "acme", "alice", "crypto.policy.get", transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator}, &got))
	assert.Equal(t, []string{"SHA-384", "SHA-512"}, got.Policy.Uses[0].Allowed)
}

// TestCryptoPolicyTools_RoundTripsEveryField proves the tools store and
// return every field of a policy unchanged.
func TestCryptoPolicyTools_RoundTripsEveryField(t *testing.T) {
	s := newCryptoPolicyMCP(t)
	sys := qrdbsdk.SystemTenantID
	req := transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeOperator,
		Policy: &transport.CryptoPolicyDocument{DefaultClass: "hybrid", Uses: []transport.CryptoPolicyUse{{
			Use: "key-service-signature", Allowed: []string{"ECDSA-SHA384", "ECDSA-SHA256"}, MinStrength: 128,
			MinRSAModulus: 3072, MinHashOutput: 256, RequiredClass: "classical", Class: "classical", Default: "ECDSA-SHA384",
			Retired: []transport.CryptoPolicyRetirement{{Name: "ECDSA-SHA256", VerifyUntil: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}},
		}}},
	}
	want := transport.CryptoPolicy{Scope: req.Scope, Revision: 1, Policy: req.Policy}

	var set, got transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.set", req, &set))
	assert.Equal(t, want, set)
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.get", transport.CryptoPolicyRequest{Scope: req.Scope}, &got))
	assert.Equal(t, want, got)
}

// TestCryptoPolicyTools_MapErrors maps each refusal to its JSON-RPC code.
func TestCryptoPolicyTools_MapErrors(t *testing.T) {
	s := newCryptoPolicyMCP(t)
	sys := qrdbsdk.SystemTenantID
	var out transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeOperator, 0, "SHA-384"), &out))

	tests := []struct {
		name, tenant, method string
		params               any
		code                 int
	}{
		{"wider tenant", "acme", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeTenant, 0, "SHA-256"), ErrCodeInvalidParams},
		{"tenant writes operator", "acme", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeOperator, 1, "SHA-384"), sdkssh.JSONRPCCodeNotFound},
		// A stale revision is ClassFailedPrecondition on every transport
		// (409 on REST, FailedPrecondition on gRPC); JSON-RPC has no member
		// for it and renders the class through the shared floor.
		{"stale revision", sys, "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeOperator, 0, "SHA-384"), ErrCodeInternalError},
		{"unknown scope", sys, "crypto.policy.get", transport.CryptoPolicyRequest{Scope: "bogus"}, ErrCodeInvalidParams},
		{"malformed params", sys, "crypto.policy.set", "not an object", ErrCodeInvalidParams},
		{"unknown policy field", sys, "crypto.policy.set", map[string]any{
			"scope": transport.CryptoPolicyScopeOperator, "revision": 1,
			"policy": map[string]any{"uses": []any{map[string]any{"use": "measurement-log-digest", "not_a_field": []string{"SHA-512"}}}},
		}, ErrCodeInvalidParams},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out map[string]any
			err := invokeOIDC(t, s, tt.tenant, "alice", tt.method, tt.params, &out)
			var keyErr *KeyOpError
			require.ErrorAs(t, err, &keyErr)
			assert.Equal(t, tt.code, keyErr.Code)
		})
	}
}

// TestCryptoPolicyTools_UnknownFieldKeepsPolicy: a set whose policy carries
// an unknown field is refused and the stored revision is unchanged.
func TestCryptoPolicyTools_UnknownFieldKeepsPolicy(t *testing.T) {
	s := newCryptoPolicyMCP(t)
	sys := qrdbsdk.SystemTenantID
	var out transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.set", digestPolicySet(transport.CryptoPolicyScopeOperator, 0, "SHA-384"), &out))

	var ignored map[string]any
	err := invokeOIDC(t, s, sys, "root", "crypto.policy.set", map[string]any{
		"scope": transport.CryptoPolicyScopeOperator, "revision": 1,
		"policy": map[string]any{"uses": []any{map[string]any{"use": "measurement-log-digest", "not_a_field": []string{"SHA-512"}}}},
	}, &ignored)
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, ErrCodeInvalidParams, keyErr.Code)

	var got transport.CryptoPolicy
	require.NoError(t, invokeOIDC(t, s, sys, "root", "crypto.policy.get", transport.CryptoPolicyRequest{Scope: transport.CryptoPolicyScopeOperator}, &got))
	assert.Equal(t, uint64(1), got.Revision)
	assert.Equal(t, []string{"SHA-384"}, got.Policy.Uses[0].Allowed)
}

// TestCryptoPolicyTools_RefusedWithoutThePair refuses a caller that lacks the
// tool's resource:action pair before dispatch.
func TestCryptoPolicyTools_RefusedWithoutThePair(t *testing.T) {
	svc := setupTestXKMS(t)
	defer cleanupXKMS()
	for method, perm := range cryptoPolicyMethods {
		rbac := newFakeRBAC()
		server := newRBACServer(t, svc, rbac)
		resp := call(server, authedCtx(), method)
		require.NotNil(t, resp.Error, method)
		assert.Equal(t, ErrCodeForbidden, resp.Error.Code, method)
		assert.Equal(t, perm, rbac.lastCall(), method)
	}
}
