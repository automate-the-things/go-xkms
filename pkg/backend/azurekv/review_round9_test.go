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
	"encoding/base64"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// An asymmetric adoption checks the secrets namespace too: a secret under
// the tenant's name or under the bare CN shares the name and the metadata
// record with the key, so the adoption is refused with ErrKeyAlreadyExists
// and the key stays untagged (go-xkms#3292 review round 9).
func TestAdoptKey_SecretOfTheNameRefused(t *testing.T) {
	ctx := context.Background()
	for _, tenant := range []string{"", "tenant-a"} {
		attrs := adoptRSAAttrs("adopt-shared-name")
		attrs.TenantID = tenant
		for name, secretName := range map[string]string{
			"bare CN":       attrs.CN,
			"tenant's name": vaultName(attrs),
		} {
			t.Run(tenant+"/"+name, func(t *testing.T) {
				client := NewMockKeyVaultClient()
				plantKey(t, client, attrs.CN, nil)
				secrets := NewMockSecretsClient()
				value := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
				secrets.SetSecretValue(secretName, &value)
				b, err := NewBackendWithClients(&Config{
					VaultURL:    "https://test-vault.vault.azure.net/",
					KeyStorage:  storage.New(),
					CertStorage: storage.New(),
				}, client, secrets)
				require.NoError(t, err)

				err = b.AdoptKey(ctx, attrs, nil)
				require.True(t, errors.Is(err, ErrKeyAlreadyExists), "got %v", err)
				require.Nil(t, client.keys[attrs.CN].tags[ownerTag], "a refused adoption writes no owner tag")
				_, err = b.GetKey(ctx, attrs)
				require.True(t, errors.Is(err, ErrKeyTenantMismatch), "a refused key must stay untagged, got %v", err)
			})
		}
	}
}

// A symmetric adoption tags the secret version whose material it checked,
// named by its identifier, and leaves every other version as it was: Key
// Vault tags belong to a version (go-xkms#3292 review round 9).
func TestAdoptKey_TagsTheCheckedSecretVersion(t *testing.T) {
	ctx := context.Background()
	b, _, secrets := tenantCheckBackend(t)
	attrs := symmetricTenantAttrs("legacy-versioned", "")
	first := base64.StdEncoding.EncodeToString([]byte("first-version-key-material-32byt"))
	second := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	secrets.SetSecretValue(attrs.CN, &first)
	older := secrets.CurrentSecretVersion(attrs.CN)
	secrets.SetSecretValue(attrs.CN, &second)
	checked := secrets.CurrentSecretVersion(attrs.CN)
	require.NotEqual(t, older, checked, "the mock keeps distinct versions")

	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	require.Equal(t, []string{attrs.CN + "/" + checked}, secrets.SecretTagUpdates(),
		"adoption tags exactly the version it read, by its identifier")
	require.NotNil(t, secrets.SecretVersionTags(attrs.CN, checked)[ownerTag], "the checked version carries the owner")
	require.Nil(t, secrets.SecretVersionTags(attrs.CN, older)[ownerTag], "an older version is left untagged")

	key, err := b.GetSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	raw, err := key.Raw()
	require.NoError(t, err)
	require.Equal(t, "0123456789abcdef0123456789abcdef", string(raw), "the adopted key is the checked version's material")
}
