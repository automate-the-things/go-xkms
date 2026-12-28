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

//go:build pkcs11

package pkcs11_test

import (
	"context"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/pkcs11"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const tokenName = "token"

// newTokenService returns a service whose only backend is a fresh token.
func newTokenService(t *testing.T, label string) (*xkms.XKMSService, *pkcs11.Backend) {
	t.Helper()
	token := pkcs11.NewProvisionedBackend(t, label)
	b, err := xkms.New(&xkms.BackendConfig{Backend: token, CertStorage: storage.New()})
	require.NoError(t, err)
	service, err := xkms.NewService(&xkms.ServiceConfig{
		Backends: map[string]xkms.Backend{tokenName: b}, DefaultBackend: tokenName,
	})
	require.NoError(t, err)

	policies, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	service.SetKeyPolicyStore(policies)
	versions, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	service.SetKeyVersionStore(versions)
	return service, token
}

// heldNames returns the names the token itself lists.
func heldNames(ctx context.Context, t *testing.T, token *pkcs11.Backend) []string {
	t.Helper()
	keys, err := token.ListKeys(ctx)
	require.NoError(t, err)
	names := make([]string, 0, len(keys))
	for _, attrs := range keys {
		require.True(t, attrs.IsSymmetric())
		names = append(names, attrs.CN)
	}
	return names
}

// TestService_SecretKeyLifecycleOnTheToken rotates an AES key, retires its
// first version and purges it: each deletion takes the key object off the
// token, and the purged key is listed no more.
func TestService_SecretKeyLifecycleOnTheToken(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"},
	})
	service, token := newTokenService(t, "service-secret-key")
	_, err := service.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: tokenName, KeyID: "aes", KeyType: "secret", Algorithm: "aes-256-gcm",
	})
	require.NoError(t, err)
	listed, err := service.ListKeys(ctx, tokenName)
	require.NoError(t, err)
	require.Len(t, listed.Keys, 1)

	_, err = service.RotateKey(ctx, &transport.RotateKeyRequest{Backend: tokenName, KeyID: "aes"})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"aes", "aes--v2"}, heldNames(ctx, t, token))

	_, err = service.RetireKeyVersion(ctx, &transport.KeyVersionRequest{Backend: tokenName, KeyID: "aes", Version: 1})
	require.NoError(t, err)
	assert.Equal(t, []string{"aes--v2"}, heldNames(ctx, t, token))

	require.NoError(t, service.DeleteKey(ctx, tokenName, "aes"))
	purged, err := service.PurgeDueKeys(ctx, "", time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
	require.NoError(t, err)
	require.Len(t, purged, 1)

	assert.Empty(t, heldNames(ctx, t, token))
	listed, err = service.ListKeys(ctx, tokenName)
	require.NoError(t, err)
	assert.Empty(t, listed.Keys)
}
