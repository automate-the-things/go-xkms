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
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// TestE2E_TrustRootToolsRefuseTenant proves each trust root tool hands the
// caller's tenant to the service, which refuses it on its own: no permission
// check stands in front of the tools here (derivedmcp), so a tool that lost
// the tenant would serve the call or answer another code. The daemon's own
// refusal, by go-qrdb's permission check, is tested in pkg/server.
func TestE2E_TrustRootToolsRefuseTenant(t *testing.T) {
	backend, registry := newE2EBackendWithBarrier(t)
	tr := connectInProcessToModule(t, backend, registry)
	svc, err := xkms.Get()
	require.NoError(t, err)
	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	svc.SetTrustRootStore(store)

	// The tenant is registered and unsealed, so the tenant gate lets its
	// caller through to the service.
	const tenant = "tenant-a"
	_, err = registry.RegisterTenantDefault(tenant)
	require.NoError(t, err)
	creds := seal.MustCredentials(t.Context(), []byte("tenant-passphrase"))
	defer creds.Secret.Destroy()
	require.NoError(t, registry.InitializeTenant(t.Context(), tenant, creds))

	as := func(tenantID string) context.Context {
		return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: tenantID})
	}
	system := as(qrdbsdk.SystemTenantID)
	listed := func(t *testing.T) []transport.TrustRoot {
		t.Helper()
		list, err := tr.TrustRootList(system, &transport.TrustRootListRequest{})
		require.NoError(t, err)
		return list.Roots
	}
	importArgs := func() map[string]string {
		ca, err := testutil.GenerateTestCA()
		require.NoError(t, err)
		return map[string]string{"pem": string(ca.CertPEM), "purpose": string(truststore.PurposeImageSigner)}
	}
	call := func(ctx context.Context, tool string, args map[string]string) error {
		data, err := json.Marshal(args)
		require.NoError(t, err)
		return tr.core.CallTool(ctx, tool, data, nil)
	}

	require.NoError(t, call(system, "xkms_v1_KeystoreService_TrustRootImport", importArgs()))
	before := listed(t)
	require.Len(t, before, 1)
	require.Equal(t, string(truststore.PurposeImageSigner), before[0].Purpose)
	named := map[string]string{"fingerprint": before[0].Fingerprint}

	for tool, args := range map[string]map[string]string{
		"xkms_v1_KeystoreService_TrustRootList":       {},
		"xkms_v1_KeystoreService_TrustRootGet":        named,
		"xkms_v1_KeystoreService_TrustRootImport":     importArgs(),
		"xkms_v1_KeystoreService_TrustRootQuarantine": named,
		"xkms_v1_KeystoreService_TrustRootRemove":     named,
	} {
		t.Run(tool, func(t *testing.T) {
			var rpcErr *RPCError
			require.ErrorAs(t, call(as(tenant), tool, args), &rpcErr)
			assert.Equal(t, qrdbsdk.MCPCodeNotFound, rpcErr.WireCode)
			assert.Equal(t, sdkssh.JSONRPCCodeNotFound, rpcErr.Code)
			assert.Contains(t, rpcErr.Message, qrdbsdk.ErrTenantMissing.Error(), "the root exists: only the tenant is refused")
			// The same root, its purpose included, and no other.
			assert.Equal(t, before, listed(t))
		})
	}
}
