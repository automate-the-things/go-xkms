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
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// tokenSecretKeys returns the names of the secret keys the token itself lists,
// whoever made them.
func tokenSecretKeys(ctx context.Context, t *testing.T, token *pkcs11.Backend) []string {
	t.Helper()
	keys, err := token.ListKeys(ctx)
	require.NoError(t, err)
	var names []string
	for _, attrs := range keys {
		if attrs.KeyType == types.KeyTypeSecret {
			names = append(names, attrs.CN)
		}
	}
	return names
}

// TestService_GivesNoReachOverAnotherSecretKey puts both of the node's
// wrapping keys, and AES keys of other software, on the token beside a key the
// service made. The service lists its own key only and refuses every call that
// names another; each of them is on the token afterwards.
func TestService_GivesNoReachOverAnotherSecretKey(t *testing.T) {
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"},
	})
	service, token := newTokenService(t, "service-other-secret")
	_, err := service.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: tokenName, KeyID: "aes", KeyType: "secret", Algorithm: "aes-256-gcm",
	})
	require.NoError(t, err)

	const frostWrapKey = "xkms-frost-wrap"
	wrapping := []string{seal.SealKeyCN, frostWrapKey}
	for _, cn := range wrapping {
		_, err := token.GenerateSecretKey(&types.KeyAttributes{
			CN: cn, KeyType: types.KeyTypeEncryption, StoreType: types.StorePKCS11,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}, 256)
		require.NoError(t, err)
	}
	pkcs11.GenerateForeignSecretKey(t, token, "foreign", "foreign")
	pkcs11.GenerateForeignSecretKey(t, token, "label.", "\x01")
	others := append([]string{"foreign", "label", "label."}, wrapping...)
	onToken := tokenSecretKeys(ctx, t, token)
	require.ElementsMatch(t, []string{"aes", "foreign", "label.", seal.SealKeyCN, frostWrapKey}, onToken)

	listed, err := service.ListKeys(ctx, tokenName)
	require.NoError(t, err)
	require.Len(t, listed.Keys, 1)
	assert.Equal(t, "aes", listed.Keys[0].KeyID)
	assert.Equal(t, 1, int(listed.Total))

	for _, keyID := range others {
		calls := map[string]func() error{
			"get": func() error { _, err := service.GetKey(ctx, tokenName, keyID); return err },
			"encrypt": func() error {
				_, err := service.Encrypt(ctx, &transport.EncryptRequest{Backend: tokenName, KeyID: keyID, Plaintext: []byte("p")})
				return err
			},
			"decrypt": func() error {
				_, err := service.Decrypt(ctx, &transport.DecryptRequest{Backend: tokenName, KeyID: keyID, Ciphertext: make([]byte, 16), Nonce: make([]byte, 12), Tag: make([]byte, 16)})
				return err
			},
			"rotate": func() error {
				_, err := service.RotateKey(ctx, &transport.RotateKeyRequest{Backend: tokenName, KeyID: keyID})
				return err
			},
			"export": func() error {
				_, err := service.ExportKey(ctx, &transport.ExportKeyRequest{Backend: tokenName, KeyID: keyID, Algorithm: "RSAES_OAEP_SHA_256"})
				return err
			},
			"copy": func() error {
				_, err := service.CopyKey(ctx, &transport.CopyKeyRequest{SourceBackend: tokenName, SourceKeyID: keyID, DestBackend: tokenName, DestKeyID: "stolen"})
				return err
			},
			"delete": func() error { return service.DeleteKey(ctx, tokenName, keyID) },
		}
		for name, call := range calls {
			assert.ErrorIs(t, call(), xkms.ErrKeyNotFound, "%s %s", name, keyID)
		}
	}

	rotated, err := service.RotateScopeKeys(ctx, &transport.RotateScopeKeysRequest{})
	require.NoError(t, err)
	require.Len(t, rotated.Results, 1)
	assert.Equal(t, "aes", rotated.Results[0].KeyID)

	for _, keyID := range wrapping {
		_, err := service.GenerateKey(ctx, &transport.GenerateKeyRequest{
			Backend: tokenName, KeyID: keyID, KeyType: "secret", Algorithm: "aes-256-gcm",
		})
		require.ErrorContains(t, err, "reserved for internal use")
		_, err = service.ImportKey(ctx, &transport.ImportKeyRequest{
			Backend: tokenName, KeyID: keyID, KeyType: "aes", KeySize: 256, Algorithm: "RSAES_OAEP_SHA_256", WrappedKeyMaterial: []byte("w"),
		})
		require.ErrorContains(t, err, "reserved for internal use")
	}
	assert.ElementsMatch(t, append(onToken, "aes--v2"), tokenSecretKeys(ctx, t, token))
}
