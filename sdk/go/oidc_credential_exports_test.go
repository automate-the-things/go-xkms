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

package xkms_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/oidc/credential"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// TestOIDCCredentialExports_BuildServiceThroughSDK proves a program builds the
// OIDC credential service through sdk/go alone, with the three names the
// oidc-credentials row promises: OIDCCredentialBarriers, and RegistryBarriers
// and New of sdk/go/oidc/credential.
func TestOIDCCredentialExports_BuildServiceThroughSDK(t *testing.T) {
	registry := xkmstest.NewBarrierRegistry(t)

	barriers := credential.RegistryBarriers(registry)
	require.NotNil(t, barriers)
	require.Implements(t, (*xkms.OIDCCredentialBarriers)(nil), barriers)

	svc, err := credential.New(barriers)
	require.NoError(t, err)
	require.IsType(t, (*xkms.OIDCCredentialService)(nil), svc)
	require.NoError(t, svc.Close())
}

// TestOIDCCredentialExports_RegistryBarriersResolveTenants proves the
// registry adapter serves a barrier for every tenant it lists (the system
// tenant at least) and refuses a tenant the registry does not hold.
func TestOIDCCredentialExports_RegistryBarriersResolveTenants(t *testing.T) {
	barriers := credential.RegistryBarriers(xkmstest.NewBarrierRegistry(t))

	tenants := barriers.Tenants()
	require.NotEmpty(t, tenants, "the system tenant always has a barrier")
	ctx := context.Background()
	for _, tenant := range tenants {
		backend, err := barriers.Barrier(tenant)
		require.NoError(t, err, "tenant %q", tenant)
		ok, err := backend.PutIfAbsent(ctx, "sdk-export-probe", []byte("v"))
		require.NoError(t, err, "tenant %q", tenant)
		require.True(t, ok, "tenant %q", tenant)
	}

	_, err := barriers.Barrier("no-such-tenant")
	require.Error(t, err, "an unknown tenant has no barrier")
}

// TestOIDCCredentialExports_NilBarriersRefused proves the constructor refuses
// a service with nowhere to seal credentials.
func TestOIDCCredentialExports_NilBarriersRefused(t *testing.T) {
	svc, err := credential.New(nil)
	require.Error(t, err)
	require.Nil(t, svc)
}
