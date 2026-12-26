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

package seal

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// interruptingSecrets stops a create between its name reservation and its
// secret write, as a process killed there would.
type interruptingSecrets struct {
	*azurekv.MockSecretsClient
}

func (s *interruptingSecrets) SetSecret(ctx context.Context, name string, params azsecrets.SetSecretParameters, opts *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	panic("interrupted")
}

// TestEnsureSealKey_AzureReservationIsNotASealKey: a reservation an
// interrupted create left holds the name with no key behind it. EnsureSealKey
// must not take it as the seal key (go-xkms#3292).
func TestEnsureSealKey_AzureReservationIsNotASealKey(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	config := &azurekv.Config{VaultURL: "https://mock-vault.vault.azure.net", KeyStorage: keyStorage, CertStorage: storage.New()}
	secrets := azurekv.NewMockSecretsClient()
	attrs := SealKeyAttributes(types.StoreAzureKV)

	interrupted, err := azurekv.NewBackendWithClients(config, azurekv.NewMockKeyVaultClient(), &interruptingSecrets{secrets})
	require.NoError(t, err)
	func() {
		defer func() { require.NotNil(t, recover(), "the create was not interrupted") }()
		_, _ = interrupted.GenerateSymmetricKey(ctx, attrs)
	}()

	b, err := azurekv.NewBackendWithClients(config, azurekv.NewMockKeyVaultClient(), secrets)
	require.NoError(t, err)
	err = EnsureSealKey(ctx, StrategyAzureKV, b, SealKeyAttributes(types.StoreAzureKV))
	require.Error(t, err, "a reservation was accepted as the seal key")
	require.True(t, errors.Is(err, backend.ErrKeyAlreadyExists), "error = %v", err)
	require.Contains(t, err.Error(), SealKeyCN)
}

// TestEnsureSealKey_AzureAsymmetricKeyIsNotASealKey: an asymmetric key on the
// seal key's name is not a seal key.
func TestEnsureSealKey_AzureAsymmetricKeyIsNotASealKey(t *testing.T) {
	ctx := context.Background()
	b, _ := newAzureKVMockBackend(t)
	asym := SealKeyAttributes(types.StoreAzureKV)
	asym.SymmetricAlgorithm = ""
	asym.KeyAlgorithm = x509.RSA
	asym.KeyType = types.KeyTypeSigning
	_, err := b.CreateKey(asym)
	require.NoError(t, err)

	err = EnsureSealKey(ctx, StrategyAzureKV, b, SealKeyAttributes(types.StoreAzureKV))
	require.Error(t, err, "an asymmetric key was accepted as the seal key")
	require.True(t, errors.Is(err, backend.ErrKeyAlreadyExists), "error = %v", err)
	require.Contains(t, err.Error(), SealKeyCN)
}
