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
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// racingSecrets writes a new, untagged version of a secret right after the
// first lookup of it by name, as another writer could between an
// adoption's check of the secret and its tag write.
type racingSecrets struct {
	*MockSecretsClient
	name  string
	value string
	raced bool
}

func (r *racingSecrets) GetSecret(ctx context.Context, name, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	resp, err := r.MockSecretsClient.GetSecret(ctx, name, version, options)
	if err == nil && name == r.name && !r.raced {
		r.raced = true
		if _, setErr := r.MockSecretsClient.SetSecret(ctx, name, azsecrets.SetSecretParameters{Value: &r.value}, nil); setErr != nil {
			return resp, setErr
		}
	}
	return resp, err
}

// The mock keeps one value and one tag set per secret version, and
// adoption writes the owner tags on the version whose material it checked:
// a version written after that check stays untagged (docs/plans/3292.md
// step 3, go-xkms#3292 review round 9, finding 3).
func TestAdoptSymmetric_TagsTheCheckedVersion(t *testing.T) {
	ctx := context.Background()
	attrs := symmetricTenantAttrs("adopt-versioned", "")
	checked := base64.StdEncoding.EncodeToString(make([]byte, 32))
	mock := NewMockSecretsClient()
	_, err := mock.SetSecret(ctx, attrs.CN, azsecrets.SetSecretParameters{Value: &checked}, nil)
	require.NoError(t, err)
	secrets := &racingSecrets{MockSecretsClient: mock, name: attrs.CN, value: base64.StdEncoding.EncodeToString(make([]byte, 16))}

	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient(), secrets)
	require.NoError(t, err)
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	require.True(t, secrets.raced, "the racing write happened")

	tags, ok := mock.secretVersionTags(attrs.CN, "v1")
	require.True(t, ok)
	require.NotNil(t, tags[ownerTag], "the checked version carries the owner")
	tags, ok = mock.secretVersionTags(attrs.CN, "v2")
	require.True(t, ok)
	require.Nil(t, tags[ownerTag], "the version written after the check stays untagged")
	require.Nil(t, tags[managedTag])
}
