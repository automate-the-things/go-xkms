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
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// go-xkms#3292: an object made before names carried the owner hash and
// before objects carried owner tags is never read as absent and never
// replaced. It answers ErrKeyNotAdopted until a system administrator adopts
// it, which keeps its bare name and its material.

// TestUpgrade_BareSecretNotAdopted: a pre-upgrade secret under its bare CN
// is ErrKeyNotAdopted (never ErrKeyNotFound) for a get and a create, and
// after AdoptKey the same value is read from the same name.
func TestUpgrade_BareSecretNotAdopted(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("legacy-seal", "")
	value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(attrs.CN, &value)

	_, err := b.GetSymmetricKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	require.False(t, errors.Is(err, backend.ErrKeyNotFound), "an existing secret is never reported absent")
	_, err = b.GenerateSymmetricKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	require.Zero(t, secrets.SetSecretCallCount(), "no new secret is written over the name")

	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	key, err := b.GetSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	raw, err := key.Raw()
	require.NoError(t, err)
	require.Equal(t, "0123456789abcdef0123456789abcdef", string(raw), "adoption keeps the material")
	require.Zero(t, secrets.SetSecretCallCount(), "adoption writes no secret value")
	_, err = secrets.GetSecret(ctx, vaultName(attrs), "", nil)
	require.True(t, isNotFound(err), "adoption copies nothing to a new name")

	data, err := storage.GetKey(ctx, b.config.KeyStorage, vaultName(attrs))
	require.NoError(t, err)
	var record map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &record))
	require.Equal(t, attrs.CN, record[cloudNameField], "the record names the vault name")

	require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrKeyTenantMismatch, "a secret that carries our owner is never adopted again")
}

// An adopted secret keeps its bare name, and Delete removes it under that
// name: the secret is gone from the vault, not only its record (go-xkms#3292).
func TestUpgrade_AdoptedSecretDeletedByItsName(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("legacy-delete", "")
	value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(attrs.CN, &value)
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))

	require.NoError(t, b.Delete(attrs))
	_, err := secrets.GetSecret(ctx, attrs.CN, "", nil)
	require.True(t, isNotFound(err), "the adopted secret is deleted under its bare name")
	_, err = b.GetSymmetricKey(ctx, attrs)
	require.Error(t, err, "a deleted secret is never read again")
}

// A legacy name of 100 characters, valid in Key Vault, stays reachable: the
// owner-suffixed name never passes the 127-character limit, so its lookup
// answers 404 and the bare name is found, adopted and used. A new key of a
// long CN is created under a name within the limit (go-xkms#3292).
func TestUpgrade_LongLegacyName(t *testing.T) {
	ctx := context.Background()
	b, mock, secrets := tenantCheckBackend(t)
	long := strings.Repeat("k", 100)

	plantKey(t, mock, long, nil)
	attrs := tenantAttrs(long, "")
	require.LessOrEqual(t, len(vaultName(attrs)), maxVaultObjectName)
	_, err := b.GetKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted, "the legacy key is found, not refused for its suffixed name")
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	path, err := useKey(b, attrs)
	require.NoError(t, err, path)

	symmetric := symmetricTenantAttrs(strings.Repeat("s", 100), "")
	value := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(symmetric.CN, &value)
	require.NoError(t, b.AdoptKey(ctx, symmetric, nil))
	_, err = b.GetSymmetricKey(ctx, symmetric)
	require.NoError(t, err)

	for _, n := range []int{94, 95, 120, 127} {
		made := tenantAttrs(strings.Repeat("n", n), "tenant-a")
		name := vaultName(made)
		require.LessOrEqual(t, len(name), maxVaultObjectName)
		require.Equal(t, name, vaultName(tenantAttrs(made.CN, "tenant-a")), "the name is the same for the same CN")
		require.NotEqual(t, name, vaultName(tenantAttrs(made.CN+"x", "tenant-a")), "another CN has another name")
		_, err := b.CreateKey(made)
		require.NoError(t, err, "CreateKey of a %d-character CN", n)
		require.True(t, keyInVault(t, mock, name))
		path, err := useKey(b, made)
		require.NoError(t, err, path)
	}
}

// TestUpgrade_BareSecretWrongSize: a secret of another key size is refused.
func TestUpgrade_BareSecretWrongSize(t *testing.T) {
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("legacy-short", "")
	value := base64.StdEncoding.EncodeToString(make([]byte, 16))
	secrets.SetSecretValue(attrs.CN, &value)
	require.ErrorIs(t, b.AdoptKey(context.Background(), attrs, nil), ErrAdoptedKeyMismatch)
}

// TestUpgrade_BareKeyNotAdopted: a pre-upgrade key under its bare CN is
// ErrKeyNotAdopted for a use and a create, and AdoptKey takes it.
func TestUpgrade_BareKeyNotAdopted(t *testing.T) {
	ctx := context.Background()
	b, mock, _ := tenantCheckBackend(t)
	attrs := tenantAttrs("legacy-root", "")
	params, err := b.getKeyParameters(attrs)
	require.NoError(t, err)
	_, err = mock.CreateKey(ctx, attrs.CN, params, nil)
	require.NoError(t, err)

	_, err = b.GetKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	_, err = b.CreateKey(attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	require.Zero(t, mock.CreateKeyCallCount(vaultName(attrs)))

	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	_, err = b.GetKey(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, 1, mock.CreateKeyCallCount(attrs.CN), "adoption creates no key")
}

// TestReserve_ConcurrentCreates: concurrent creates of one name reach Key
// Vault once; every other create gets ErrKeyAlreadyExists.
func TestReserve_ConcurrentCreates(t *testing.T) {
	b, mock, _ := tenantCheckBackend(t)
	attrs := tenantAttrs("racy", "tenant-a")

	const n = 8
	var wg sync.WaitGroup
	errsCh := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := b.CreateKey(tenantAttrs("racy", "tenant-a"))
			errsCh <- err
		}()
	}
	wg.Wait()
	close(errsCh)
	ok := 0
	for err := range errsCh {
		if err == nil {
			ok++
			continue
		}
		require.ErrorIs(t, err, ErrKeyAlreadyExists)
	}
	require.Equal(t, 1, ok)
	require.Equal(t, 1, mock.CreateKeyCallCount(vaultName(attrs)), "exactly one cloud call")
}

// TestReserve_SecretThenKey: a secret and a key of one name share one
// reservation; the second create is refused before any cloud call.
func TestReserve_SecretThenKey(t *testing.T) {
	ctx := context.Background()
	b, mock, secrets := tenantCheckBackend(t)
	_, err := b.GenerateSymmetricKey(ctx, symmetricTenantAttrs("both", "tenant-a"))
	require.NoError(t, err)
	require.Equal(t, 1, secrets.SetSecretCallCount())

	attrs := tenantAttrs("both", "tenant-a")
	_, err = b.CreateKey(attrs)
	require.ErrorIs(t, err, ErrKeyAlreadyExists)
	require.Zero(t, mock.CreateKeyCallCount(vaultName(attrs)), "no cloud call")

	_, err = b.CreateSecretKey(attrs, 32)
	require.ErrorIs(t, err, ErrKeyAlreadyExists)
	require.Zero(t, mock.CreateKeyCallCount(vaultName(attrs)), "no cloud call")
}

// TestReserve_ReleasedOnCloudFailure: a failed cloud call releases the
// name, so a later create succeeds.
func TestReserve_ReleasedOnCloudFailure(t *testing.T) {
	b, mock, _ := tenantCheckBackend(t)
	attrs := tenantAttrs("retry", "tenant-a")
	mock.SetCreateError(errors.New("vault unavailable"))
	_, err := b.CreateKey(attrs)
	require.Error(t, err)
	mock.SetCreateError(nil)
	_, err = b.CreateKey(attrs)
	require.NoError(t, err, "the failed create released its reservation")
}

// TestVaultKeyFound_IncompleteAnswer: an answer without a key or a key
// identifier is ErrKeyRetrievalFailed; it never means the key is absent.
func TestVaultKeyFound_IncompleteAnswer(t *testing.T) {
	for name, resp := range map[string]azkeys.GetKeyResponse{
		"no key":        {},
		"no identifier": {KeyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{}}},
	} {
		t.Run(name, func(t *testing.T) {
			found, err := vaultKeyFound("k", resp, nil)
			require.False(t, found)
			require.ErrorIs(t, err, ErrKeyRetrievalFailed)
		})
	}
}
