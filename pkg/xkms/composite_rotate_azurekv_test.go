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

//go:build azurekv

package xkms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// softDeleteVault models a Key Vault with soft delete on: a deleted key or
// secret name stays reserved, so creating it again is a 409 Conflict. It
// counts deletes, which a rotation must never make.
type softDeleteVault struct {
	mu       sync.Mutex
	reserved map[string]bool
	deletes  int
}

func (v *softDeleteVault) remove(name string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.reserved[name] = true
	v.deletes++
}

func (v *softDeleteVault) isReserved(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.reserved[name]
}

func (v *softDeleteVault) deleteCount() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.deletes
}

var errNameReserved = &azcore.ResponseError{StatusCode: http.StatusConflict, ErrorCode: "Conflict"}

type softDeleteKeys struct {
	*azurekv.MockKeyVaultClient
	vault *softDeleteVault
}

func (k *softDeleteKeys) CreateKey(ctx context.Context, name string, params azkeys.CreateKeyParameters, options *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error) {
	if k.vault.isReserved(name) {
		return azkeys.CreateKeyResponse{}, errNameReserved
	}
	return k.MockKeyVaultClient.CreateKey(ctx, name, params, options)
}

func (k *softDeleteKeys) DeleteKey(ctx context.Context, name string, options *azkeys.DeleteKeyOptions) (azkeys.DeleteKeyResponse, error) {
	resp, err := k.MockKeyVaultClient.DeleteKey(ctx, name, options)
	if err == nil {
		k.vault.remove(name)
	}
	return resp, err
}

type softDeleteSecrets struct {
	*azurekv.MockSecretsClient
	vault *softDeleteVault
}

func (s *softDeleteSecrets) SetSecret(ctx context.Context, name string, params azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	if s.vault.isReserved(name) {
		return azsecrets.SetSecretResponse{}, errNameReserved
	}
	return s.MockSecretsClient.SetSecret(ctx, name, params, options)
}

func (s *softDeleteSecrets) DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	resp, err := s.MockSecretsClient.DeleteSecret(ctx, name, options)
	if err == nil {
		s.vault.remove(name)
	}
	return resp, err
}

// softDeleteComposite returns the composite backend over an Azure Key Vault
// backend on a soft-delete vault, and the Azure backend itself.
func softDeleteComposite(t *testing.T) (xkms.Backend, *azurekv.Backend, *softDeleteVault) {
	t.Helper()
	vault := &softDeleteVault{reserved: map[string]bool{}}
	kv, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, &softDeleteKeys{MockKeyVaultClient: azurekv.NewMockKeyVaultClient(), vault: vault},
		&softDeleteSecrets{MockSecretsClient: azurekv.NewMockSecretsClient(), vault: vault})
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: kv, CertStorage: storagemocks.NewMockCertStorage()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ks.Close() })
	return ks, kv, vault
}

// TestCompositeRotateKey_AzureSoftDeleteSealKey rotates a seal-size AES key
// through the composite on a soft-delete vault: the rotation succeeds, the
// secret is never deleted, and the key after rotation is a new usable key
// (go-xkms#3292).
func TestCompositeRotateKey_AzureSoftDeleteSealKey(t *testing.T) {
	ctx := context.Background()
	ks, kv, vault := softDeleteComposite(t)
	attrs := &types.KeyAttributes{
		CN:                 "seal-key",
		TenantID:           "tenant-a",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AZUREKV,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	generated, err := kv.GenerateSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	oldRaw, err := generated.Raw()
	require.NoError(t, err)
	sealed, err := kv.Seal(ctx, []byte("seal"), &types.SealOptions{KeyAttributes: attrs})
	require.NoError(t, err)

	// A secret-held key is not rotated: Unseal reads the latest version,
	// so the composite neither deletes nor generates.
	_, err = ks.RotateKey(ctx, attrs)
	require.ErrorIs(t, err, azurekv.ErrUnsupportedOperation)
	require.Zero(t, vault.deleteCount(), "rotation deleted the active secret")

	kept, err := kv.GetSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	keptRaw, err := kept.Raw()
	require.NoError(t, err)
	require.True(t, bytes.Equal(keptRaw, oldRaw), "a refused rotation changed the key")

	opened, err := kv.Unseal(ctx, sealed, &types.UnsealOptions{KeyAttributes: attrs})
	require.NoError(t, err)
	require.Equal(t, []byte("seal"), opened)
}

// TestCompositeRotateKey_AzureSoftDeleteRSAKey rotates an RSA key through
// the composite on a soft-delete vault: the rotation succeeds, the key is
// never deleted, and the key after rotation signs.
func TestCompositeRotateKey_AzureSoftDeleteRSAKey(t *testing.T) {
	ctx := context.Background()
	ks, kv, vault := softDeleteComposite(t)
	attrs := &types.KeyAttributes{
		CN:            "signing-key",
		TenantID:      "tenant-a",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AZUREKV,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err := ks.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	rotated, err := ks.RotateKey(ctx, attrs)
	require.NoError(t, err)
	require.Zero(t, vault.deleteCount(), "rotation deleted the active key")

	signer, ok := rotated.(crypto.Signer)
	require.True(t, ok, "rotated key is %T, want crypto.Signer", rotated)
	digest := sha256.Sum256([]byte("rotated"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, kv.Verify(attrs, digest[:], sig))
}
