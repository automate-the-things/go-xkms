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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// interruptRotation rotates attrs' key with a tag write that fails, and
// returns the version the rotation left without owner tags.
func interruptRotation(t *testing.T, b *Backend, mock *MockKeyVaultClient, attrs *types.KeyAttributes) string {
	t.Helper()
	failed := errors.New("vault unavailable")
	mock.SetUpdateError(failed)
	require.ErrorIs(t, b.RotateKey(context.Background(), attrs), failed)
	mock.SetUpdateError(nil)
	require.Empty(t, mock.keys[vaultName(attrs)].tags, "the new version has no owner tags")
	return mock.keys[vaultName(attrs)].version
}

// restarted returns a new backend over b's store and the same vault: it
// knows nothing of a rotation b left unfinished.
func restarted(t *testing.T, b *Backend, mock *MockKeyVaultClient, secrets *MockSecretsClient) *Backend {
	t.Helper()
	again, err := NewBackendWithClients(b.config, mock, secrets)
	require.NoError(t, err)
	return again
}

// plantOctKey makes an oct key of the size directly in the vault.
func plantOctKey(t *testing.T, mock *MockKeyVaultClient, name string, bits int32) {
	t.Helper()
	kty := azkeys.KeyTypeOct
	_, err := mock.CreateKey(context.Background(), name, azkeys.CreateKeyParameters{Kty: &kty, KeySize: &bits}, nil)
	require.NoError(t, err)
}

// TestRotateKey_RetryFinishesAnOctKeyRotation: the owner's retry after a
// failed tag write finishes the same rotation of an oct key, as it does for
// an asymmetric key, and makes no further version.
func TestRotateKey_RetryFinishesAnOctKeyRotation(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	owner := symmetricTenantAttrs("half-rotated-oct", "tenant-a")
	_, err := b.CreateSecretKey(owner, 32)
	require.NoError(t, err)
	before := mock.keys[vaultName(owner)].version
	version := interruptRotation(t, b, mock, owner)
	require.NotEqual(t, before, version)

	require.Error(t, b.RotateKey(ctx, symmetricTenantAttrs("half-rotated-oct", "tenant-b")), "another tenant cannot finish it")
	require.Empty(t, mock.keys[vaultName(owner)].tags)

	require.NoError(t, b.RotateKey(ctx, owner))
	require.Equal(t, version, mock.keys[vaultName(owner)].version, "the retry makes no further version")
	require.NoError(t, checkOwnerTags("key", vaultName(owner), mock.keys[vaultName(owner)].tags, owner))

	require.NoError(t, b.RotateKey(ctx, owner), "a later rotation is a new one")
	require.NotEqual(t, version, mock.keys[vaultName(owner)].version)
}

// TestAdoptKey_FinishesAnInterruptedRotation: after a restart a use of a key
// whose rotation was interrupted answers ErrKeyNotAdopted, which names
// AdoptKey. AdoptKey writes the missing owner tags on that version, for the
// tenant that owns the version before it.
func TestAdoptKey_FinishesAnInterruptedRotation(t *testing.T) {
	ctx := context.Background()

	t.Run("asymmetric", func(t *testing.T) {
		first, mock, secrets := tenantCheckBackend(t)
		owner := tenantAttrs("restart-rsa", "tenant-a")
		_, err := first.CreateKey(owner)
		require.NoError(t, err)
		version := interruptRotation(t, first, mock, owner)
		b := restarted(t, first, mock, secrets)

		_, err = b.Signer(ctx, owner)
		require.ErrorIs(t, err, ErrKeyNotAdopted)
		require.ErrorIs(t, b.RotateKey(ctx, owner), ErrKeyNotAdopted)

		require.ErrorIs(t, b.AdoptKey(ctx, tenantAttrs("restart-rsa", "tenant-b"), nil), backend.ErrKeyNotFound)
		wrong, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		require.ErrorIs(t, b.AdoptKey(ctx, owner, wrong.Public()), ErrAdoptedKeyMismatch)
		require.Empty(t, mock.keys[vaultName(owner)].tags, "a refused adoption writes no tag")

		require.NoError(t, b.AdoptKey(ctx, owner, mock.keys[vaultName(owner)].publicKey))
		require.Equal(t, version, mock.keys[vaultName(owner)].version, "adoption makes no version")
		_, err = b.Signer(ctx, owner)
		require.NoError(t, err)
		require.ErrorIs(t, b.AdoptKey(ctx, owner, nil), ErrKeyAlreadyExists, "a finished rotation is not adopted again")
	})

	t.Run("symmetric", func(t *testing.T) {
		first, mock, secrets := tenantCheckBackend(t)
		owner := symmetricTenantAttrs("restart-oct", "tenant-a")
		_, err := first.CreateSecretKey(owner, 32)
		require.NoError(t, err)
		version := interruptRotation(t, first, mock, owner)
		b := restarted(t, first, mock, secrets)

		require.ErrorIs(t, b.RotateKey(ctx, owner), ErrKeyNotAdopted)
		require.NoError(t, b.AdoptKey(ctx, owner, nil))
		require.Equal(t, version, mock.keys[vaultName(owner)].version)
		require.NoError(t, b.RotateKey(ctx, owner))
	})

	t.Run("imported", func(t *testing.T) {
		first, mock, secrets := tenantCheckBackend(t)
		owner := tenantAttrs("restart-import", "tenant-a")
		require.NoError(t, first.ImportKey(ctx, owner, wrapForImport(t, first, owner)))
		interruptRotation(t, first, mock, owner)
		b := restarted(t, first, mock, secrets)

		require.NoError(t, b.AdoptKey(ctx, owner, nil))
		_, err := b.Signer(ctx, owner)
		require.NoError(t, err)
	})
}

// TestAdoptKey_UntaggedVersionWithoutProofRefused: with no earlier version
// that carries the tenant's owner tags, an untagged key under the owner-hash
// name stays refused and untagged.
func TestAdoptKey_UntaggedVersionWithoutProofRefused(t *testing.T) {
	ctx := context.Background()
	for name, breakProof := range map[string]func(t *testing.T, b *Backend, mock *MockKeyVaultClient, attrs *types.KeyAttributes){
		"no record": func(t *testing.T, b *Backend, _ *MockKeyVaultClient, attrs *types.KeyAttributes) {
			require.NoError(t, storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(attrs)))
		},
		"earlier version of another tenant": func(_ *testing.T, _ *Backend, mock *MockKeyVaultClient, attrs *types.KeyAttributes) {
			for _, version := range mock.keys[vaultName(attrs)].versions {
				version.tags = withOwnerTags(nil, "tenant-b")
			}
		},
		"earlier version untagged": func(_ *testing.T, _ *Backend, mock *MockKeyVaultClient, attrs *types.KeyAttributes) {
			for _, version := range mock.keys[vaultName(attrs)].versions {
				version.tags = nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, mock, _ := tenantCheckBackend(t)
			owner := tenantAttrs("no-proof", "tenant-a")
			_, err := b.CreateKey(owner)
			require.NoError(t, err)
			interruptRotation(t, b, mock, owner)
			breakProof(t, b, mock, owner)

			require.ErrorIs(t, b.AdoptKey(ctx, owner, nil), ErrKeyAlreadyExists)
			require.Empty(t, mock.keys[vaultName(owner)].tags)
		})
	}
}

// TestGetSymmetricKey_OctKey: a symmetric key held as an oct key exists, so
// it is never reported as not found; its material cannot be read, and only
// its owner is told so.
func TestGetSymmetricKey_OctKey(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	owner := symmetricTenantAttrs("oct-held", "tenant-a")
	_, err := b.CreateSecretKey(owner, 32)
	require.NoError(t, err)

	_, err = b.GetSymmetricKey(ctx, owner)
	require.ErrorIs(t, err, ErrUnsupportedOperation)
	require.NotErrorIs(t, err, backend.ErrKeyNotFound)
	require.ErrorContains(t, err, "does not leave the vault")

	plantOctKey(t, mock, "oct-external", 256)
	_, err = b.GetSymmetricKey(ctx, symmetricTenantAttrs("oct-external", "tenant-a"))
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	require.NoError(t, b.AdoptKey(ctx, symmetricTenantAttrs("oct-external", "tenant-a"), nil))
	_, err = b.GetSymmetricKey(ctx, symmetricTenantAttrs("oct-external", "tenant-b"))
	require.ErrorIs(t, err, ErrKeyTenantMismatch)
	require.NotErrorIs(t, err, ErrUnsupportedOperation)

	_, err = b.GetSymmetricKey(ctx, symmetricTenantAttrs("never-made", "tenant-a"))
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// TestKeysClientAlone_BuildsNoSecretsClient: a backend over an injected keys
// client alone refuses every secret operation and never builds a real
// secrets client.
func TestKeysClientAlone_BuildsNoSecretsClient(t *testing.T) {
	ctx := context.Background()
	b := newAdoptKeysOnlyBackend(t, NewMockKeyVaultClient())
	attrs := symmetricTenantAttrs("keys-only", "")

	_, err := b.GetSymmetricKey(ctx, attrs)
	require.ErrorIs(t, err, ErrUnsupportedOperation)
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrUnsupportedOperation)
	require.ErrorIs(t, b.initSecretsClient(ctx), ErrUnsupportedOperation)
	require.Nil(t, b.secretsClient)
}

func newAdoptKeysOnlyBackend(t *testing.T, client KeyVaultClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)
	return b
}

// TestAdoptKey_SymmetricChecks: an oct key of another size than the
// attributes name is refused, and so is an expected public key, which no
// symmetric key has. Neither writes a tag.
func TestAdoptKey_SymmetricChecks(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("oct-size", "tenant-a")
	plantOctKey(t, mock, attrs.CN, 128)
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrAdoptedKeyMismatch)
	require.Empty(t, mock.keys[attrs.CN].tags)

	plantOctKey(t, mock, "oct-expected", 256)
	expected, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	attrs = symmetricTenantAttrs("oct-expected", "tenant-a")
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, expected.Public()), backend.ErrNotSupported)
	require.Empty(t, mock.keys[attrs.CN].tags)
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
}

// TestAdoptKey_KeyAfterItsSecretIsGone is the operator's way out of a key and
// a secret made before the upgrade under one CN: the secret is adopted, and
// once it is deleted in Key Vault the key is adopted under the same CN.
func TestAdoptKey_KeyAfterItsSecretIsGone(t *testing.T) {
	ctx := context.Background()
	b, mock, secrets := tenantCheckBackend(t)
	key := tenantAttrs("both-kinds", "tenant-a")
	secret := symmetricTenantAttrs("both-kinds", "tenant-a")
	plantKey(t, mock, key.CN, nil)
	value := base64.StdEncoding.EncodeToString(make([]byte, 32))
	secrets.SetSecretValue(secret.CN, &value)

	require.NoError(t, b.AdoptKey(ctx, secret, nil))
	_, err := b.GetSymmetricKey(ctx, secret)
	require.NoError(t, err, "the adopted secret can be read")
	require.ErrorIs(t, b.AdoptKey(ctx, key, nil), ErrKeyAlreadyExists)
	require.ErrorIs(t, b.Delete(secret), ErrKeyNotAdopted)

	secrets.DeleteSecretValue(secret.CN)
	require.NoError(t, b.AdoptKey(ctx, key, nil))
	_, err = b.Signer(ctx, key)
	require.NoError(t, err)
}
