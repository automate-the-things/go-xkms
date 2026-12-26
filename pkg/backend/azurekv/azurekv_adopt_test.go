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

package azurekv

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

var _ types.KeyAdopter = (*Backend)(nil)

// newAdoptBackend builds a backend over client with a fresh, empty metadata
// store, as a process sees it after its storage was wiped.
func newAdoptBackend(t *testing.T, client KeyVaultClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client, NewMockSecretsClient())
	require.NoError(t, err)
	return b
}

func adoptRSAAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN:            cn,
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AZUREKV,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
		Custody:       types.KeyCustodyModeExternal,
	}
}

// TestAdoptKey_AfterMetadataLoss checks that a Key Vault key whose metadata
// record was lost is taken back by AdoptKey, keeps its public key, and that
// no second key is created.
func TestAdoptKey_AfterMetadataLoss(t *testing.T) {
	ctx := context.Background()
	client := NewMockKeyVaultClient()
	attrs := adoptRSAAttrs("adopt-ca")

	// A key made outside go-xkms carries no owner tag: every use is
	// refused until AdoptKey writes the tags (go-xkms#3292).
	plantKey(t, client, attrs.CN, nil)
	before := client.keys[attrs.CN].publicKey

	wiped := newAdoptBackend(t, client)
	_, err := wiped.GetKey(ctx, attrs)
	require.True(t, errors.Is(err, ErrKeyTenantMismatch), "got %v", err)

	require.NoError(t, wiped.AdoptKey(ctx, attrs, nil))
	_, err = wiped.GetKey(ctx, attrs)
	require.NoError(t, err)

	after, err := wiped.Signer(ctx, attrs)
	require.NoError(t, err)
	pub, ok := after.Public().(interface{ Equal(x crypto.PublicKey) bool })
	require.True(t, ok)
	require.True(t, pub.Equal(before), "adopted key has another public key")
	require.Equal(t, 1, client.CreateKeyCallCount(attrs.CN), "AdoptKey must not create a key")
}

// TestAdoptKey_WrongAlgorithmRefused checks that a remote key of another
// algorithm or size is refused and no record is written.
func TestAdoptKey_WrongAlgorithmRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockKeyVaultClient()
	attrs := adoptRSAAttrs("adopt-mismatch")
	plantKey(t, client, attrs.CN, nil)

	ecdsaAttrs := adoptRSAAttrs(attrs.CN)
	ecdsaAttrs.KeyAlgorithm = x509.ECDSA
	ecdsaAttrs.RSAAttributes = nil
	ecdsaAttrs.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}

	bigger := adoptRSAAttrs(attrs.CN)
	bigger.RSAAttributes = &types.RSAAttributes{KeySize: 3072}

	for name, want := range map[string]*types.KeyAttributes{"ecdsa": ecdsaAttrs, "rsa-3072": bigger} {
		t.Run(name, func(t *testing.T) {
			b := newAdoptBackend(t, client)
			err := b.AdoptKey(ctx, want, nil)
			require.True(t, errors.Is(err, ErrAdoptedKeyMismatch), "got %v", err)
			_, err = b.GetKey(ctx, want)
			require.True(t, errors.Is(err, ErrKeyTenantMismatch), "a refused key must stay untagged, got %v", err)
		})
	}
}

// TestAdoptKey_DisabledKeyRefused checks that a Key Vault key an operator
// disabled is not adopted and leaves no record: a CA must not take back a
// key that was switched off.
func TestAdoptKey_DisabledKeyRefused(t *testing.T) {
	ctx := context.Background()
	client := NewMockKeyVaultClient()
	attrs := adoptRSAAttrs("adopt-disabled")
	plantKey(t, client, attrs.CN, nil)
	require.True(t, client.SetKeyEnabled(attrs.CN, false))

	b := newAdoptBackend(t, client)
	err := b.AdoptKey(ctx, attrs, nil)
	require.True(t, errors.Is(err, ErrAdoptedKeyMismatch), "got %v", err)
	_, err = b.GetKey(ctx, attrs)
	require.True(t, errors.Is(err, ErrKeyTenantMismatch), "a refused key must stay untagged, got %v", err)
	require.Equal(t, 1, client.CreateKeyCallCount(attrs.CN), "AdoptKey must not create a key")

	require.True(t, client.SetKeyEnabled(attrs.CN, true))
	require.NoError(t, b.AdoptKey(ctx, attrs, nil), "the key is adopted once it is enabled again")
}

// TestAdoptKey_SecretOfTheNameRefused checks that an asymmetric adoption
// checks the secrets namespace as create and symmetric adoption do: a secret
// under the bare CN or under the tenant's owner-hash name shares the key's
// name and metadata record, so the key is refused untagged and no record is
// written (go-xkms#3292 review round 9, finding 6).
func TestAdoptKey_SecretOfTheNameRefused(t *testing.T) {
	ctx := context.Background()
	for name, secretName := range map[string]func(*types.KeyAttributes) string{
		"bare name":       func(a *types.KeyAttributes) string { return a.CN },
		"owner-hash name": vaultName,
	} {
		t.Run(name, func(t *testing.T) {
			client := NewMockKeyVaultClient()
			secrets := NewMockSecretsClient()
			attrs := adoptRSAAttrs("adopt-shared-name")
			plantKey(t, client, attrs.CN, nil)
			value := base64.StdEncoding.EncodeToString(make([]byte, 32))
			_, err := secrets.SetSecret(ctx, secretName(attrs), azsecrets.SetSecretParameters{Value: &value}, nil)
			require.NoError(t, err)
			b, err := NewBackendWithClients(&Config{
				VaultURL:    "https://test-vault.vault.azure.net/",
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			}, client, secrets)
			require.NoError(t, err)

			err = b.AdoptKey(ctx, attrs, nil)
			require.True(t, errors.Is(err, ErrKeyAlreadyExists), "got %v", err)
			_, err = b.GetKey(ctx, attrs)
			require.True(t, errors.Is(err, ErrKeyTenantMismatch), "a refused key must stay untagged, got %v", err)
		})
	}
}

// TestAdoptKey_NoRemoteKey checks that AdoptKey reports ErrKeyNotFound when
// Key Vault has no key under the name, so the caller may generate one.
func TestAdoptKey_NoRemoteKey(t *testing.T) {
	client := NewMockKeyVaultClient()
	client.SetGetError(&azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"})
	err := newAdoptBackend(t, client).AdoptKey(context.Background(), adoptRSAAttrs("adopt-none"), nil)
	require.True(t, errors.Is(err, backend.ErrKeyNotFound), "got %v", err)
}
