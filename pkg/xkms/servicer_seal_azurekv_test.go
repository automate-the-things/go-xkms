//go:build azurekv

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

package xkms

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// azureSealService returns a service on an Azure Key Vault backend and the
// client that holds its symmetric keys.
func azureSealService(t *testing.T) (*XKMSService, *azurekv.MockSecretsClient) {
	t.Helper()
	svc, secrets, _ := azureSealServiceOn(t, storage.New())
	return svc, secrets
}

// azureSealServiceOn is azureSealService with its key records in records. It
// returns the key provider too.
func azureSealServiceOn(t *testing.T, records storage.Backend) (*XKMSService, *azurekv.MockSecretsClient, types.KeyProvider) {
	t.Helper()
	secrets := azurekv.NewMockSecretsClient()
	provider, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  records,
		CertStorage: storage.New(),
	}, azurekv.NewMockKeyVaultClient(), secrets)
	require.NoError(t, err)
	return cloudSealService(t, provider), secrets, provider
}

// unreadableRecords is a storage whose reads fail while down is set.
type unreadableRecords struct {
	storage.Backend
	down bool
}

func (u *unreadableRecords) Get(ctx context.Context, key string) ([]byte, error) {
	if u.down {
		return nil, errors.New("storage is down")
	}
	return u.Backend.Get(ctx, key)
}

// A first Seal without a key ID creates an AES-256 key in Azure Key Vault
// (#3970).
func TestSeal_AzureKVDefaultKey(t *testing.T) {
	svc, secrets := azureSealService(t)
	requireDefaultKeySeals(t, svc, secrets.SetSecretCallCount)
}

// Azure Key Vault replaces a secret written again under its name. First
// seals that run together create the default sealing key once, so what each
// of them sealed still unseals.
func TestSeal_AzureKVConcurrentFirstSealsShareTheDefaultKey(t *testing.T) {
	svc, secrets := azureSealService(t)
	const seals = 8
	var (
		wg     sync.WaitGroup
		sealed [seals]*transport.SealResponse
		errs   [seals]error
	)
	for i := range seals {
		wg.Go(func() { sealed[i], errs[i] = sealDefault(svc, "", "secret") })
	}
	wg.Wait()
	for i := range seals {
		require.NoError(t, errs[i])
		requireUnseals(t, svc, "", "secret", sealed[i])
	}
	assert.Equal(t, 1, secrets.SetSecretCallCount())
}

// The Azure backend records no tenant, so a tenant finds no default sealing
// key of its own there. Its refused Seal leaves the system tenant's key as
// it was.
func TestSeal_AzureKVTenantLeavesTheSystemDefaultKey(t *testing.T) {
	svc, secrets := azureSealService(t)
	sealed, err := sealDefault(svc, "", "system secret")
	require.NoError(t, err)

	_, err = sealDefault(svc, "tenant-a", "a's secret")
	require.ErrorIs(t, err, ErrKeyNotFound)
	assert.Equal(t, 1, secrets.SetSecretCallCount())
	requireUnseals(t, svc, "", "system secret", sealed)
}

// Deleting the default sealing key removes its record and leaves its secret
// in Azure Key Vault. Sealed data still names that key, so neither Unseal
// nor the next Seal without a key ID makes a new one under its name.
func TestSeal_AzureKVDeletedDefaultKeyIsNotReplaced(t *testing.T) {
	svc, secrets, provider := azureSealServiceOn(t, storage.New())
	sealed, err := sealDefault(svc, "", "secret")
	require.NoError(t, err)
	attrs := defaultSealingKeyAttributes(types.BackendTypeAzureKV)
	require.NoError(t, provider.DeleteKey(ctxFor(""), attrs))

	_, err = svc.Unseal(ctxFor(""), unsealOf("", sealed))
	require.ErrorIs(t, err, ErrKeyNotFound)
	_, err = sealDefault(svc, "", "later secret")
	require.ErrorContains(t, err, "has no record")
	assert.Equal(t, 1, secrets.SetSecretCallCount())
}

// A default sealing key whose record cannot be read is not a missing one:
// Seal reports the failure, and the key still opens what it sealed.
func TestSeal_AzureKVUnreadableRecordCreatesNoKey(t *testing.T) {
	records := &unreadableRecords{Backend: storage.New()}
	svc, secrets, _ := azureSealServiceOn(t, records)
	sealed, err := sealDefault(svc, "", "secret")
	require.NoError(t, err)

	records.down = true
	_, err = sealDefault(svc, "", "later secret")
	require.ErrorContains(t, err, "storage is down")
	assert.Equal(t, 1, secrets.SetSecretCallCount())

	records.down = false
	requireUnseals(t, svc, "", "secret", sealed)
}
