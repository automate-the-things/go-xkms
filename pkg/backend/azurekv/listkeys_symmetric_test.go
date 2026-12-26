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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestBackend_ListKeys_RestoresSymmetricAlgorithm verifies that a persisted
// symmetric key is listed with its AEAD, so the service meters its
// encryptions (Codex round 6, #2466): an AES-GCM key listed without it
// reported zero AEAD operations and bytes.
func TestBackend_ListKeys_RestoresSymmetricAlgorithm(t *testing.T) {
	ctx := context.Background()
	keyStorage := storage.New()
	require.NoError(t, storage.SaveKey(ctx, keyStorage, "sym",
		[]byte(`{"key_type":"encryption","algorithm":"aes256-gcm","key_size":256,"symmetric":true}`)))
	require.NoError(t, storage.SaveKey(ctx, keyStorage, "asym",
		[]byte(`{"key_type":"signing","algorithm":"RSA"}`)))
	b, err := NewBackendWithClients(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  keyStorage,
		CertStorage: storage.New(),
	}, NewMockKeyVaultClient(), NewMockSecretsClient())
	require.NoError(t, err)

	keys, err := b.ListKeys(ctx)
	require.NoError(t, err)
	got := map[string]types.SymmetricAlgorithm{}
	for _, k := range keys {
		got[k.CN] = k.SymmetricAlgorithm
	}
	assert.Equal(t, types.SymmetricAES256GCM, got["sym"])
	assert.Empty(t, got["asym"])
}
