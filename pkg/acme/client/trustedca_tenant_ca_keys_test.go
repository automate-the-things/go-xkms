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

package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms/backendkms"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTrustedCA_MultiTenantTenantCAKeysFromKMSService: a multi-tenant
// TrustedCA built with WithKMSService hands that key service to its tenant
// admin service, so a tenant root CA can be created through the library.
func TestTrustedCA_MultiTenantTenantCAKeysFromKMSService(t *testing.T) {
	provider, err := software.NewBackend(&software.Config{KeyStorage: xkmsstorage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: xkmsstorage.New()})
	require.NoError(t, err)

	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)
	factory, err := objstore.NewTenantAwareFactoryFromKVStore(kv)
	require.NoError(t, err)

	ca := newMockCA()
	ca.On("KeyStore").Return(nil).Maybe()
	tca, err := New(
		WithCA(ca),
		WithStorageFactory(factory),
		WithQRDB(newTestQRDB(t)),
		WithMultiTenant(),
		WithKMSService(backendkms.NewForBackend(base)),
		WithConfig(validConfig()),
	)
	require.NoError(t, err)
	tenants := tca.TenantService()
	require.NotNil(t, tenants)

	platform := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "library-host", TenantID: qrdbsdk.SystemTenantID,
	})
	info, err := tenants.CreateTenantRootCA(platform, "library-tenant", admin.CreateTenantRootCARequest{
		CommonName: "Library Root", KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err, "the WithKMSService key service makes the tenant CA key")
	require.NotNil(t, info)
}
