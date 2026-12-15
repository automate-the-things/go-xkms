// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package apimodule

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	"github.com/stretchr/testify/require"
)

// fakeTenantStores resolves every tenant to its own memory store.
type fakeTenantStores struct {
	stores map[string]*kvstore.MemoryKVStore
	asked  []string
}

func (f *fakeTenantStores) Resolve(_ context.Context, tenantID string) (kvstore.KVStore, error) {
	f.asked = append(f.asked, tenantID)
	kv, ok := f.stores[tenantID]
	if !ok {
		return nil, errors.New("sealed")
	}
	return kv, nil
}

// TestTenantCredentialFactory_WritesOnlyToTheTenantStore pins that the
// self-built host's tenant relying parties get a DAO factory over the
// tenant's own store from the host's WithTenantStores resolver, so a tenant
// passkey is written there and never through the deployment-wide factory.
func TestTenantCredentialFactory_WritesOnlyToTheTenantStore(t *testing.T) {
	tenantKV := kvstore.NewMemoryKVStore()
	resolver := &fakeTenantStores{stores: map[string]*kvstore.MemoryKVStore{"tenant-b": tenantKV}}
	build := tenantCredentialFactory(func() qrdbsdk.TenantStoreResolver { return resolver })

	factory, err := build("tenant-b")
	require.NoError(t, err)
	require.NotNil(t, factory)
	require.Equal(t, []string{"tenant-b"}, resolver.asked)

	_, err = build("tenant-c")
	require.Error(t, err, "a tenant whose store does not resolve is not built")

	none := tenantCredentialFactory(func() qrdbsdk.TenantStoreResolver { return nil })
	_, err = none("tenant-b")
	require.ErrorIs(t, err, ErrNoTenantStores)
}
