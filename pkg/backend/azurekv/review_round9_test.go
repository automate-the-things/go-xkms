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
