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

//go:build awskms

package awskms

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// A tenant's symmetric key stored before an upgrade, under its bare common
// name, still resolves for that tenant after the upgrade once the operator
// assigns it to the tenant (Config.LegacyTenantKeys), so ciphertext sealed
// before it stays decryptable; another tenant never resolves it.
func TestPreUpgradeTenantSymmetricKey_StillResolves(t *testing.T) {
	ctx := context.Background()
	mem, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	b, err := NewBackendWithClient(&Config{
		Region: "us-east-1", KeyStorage: mem, CertStorage: storage.New(),
		LegacyTenantKeys: map[string]string{"tenant-seal": "tenant-a"},
	}, &MockKMSClient{})
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:                 "tenant-seal",
		TenantID:           "tenant-a",
		KeyType:            backend.KEY_TYPE_SECRET,
		StoreType:          backend.STORE_AWSKMS,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	meta, err := json.Marshal(map[string]interface{}{"key_id": "pre-upgrade-key", "algorithm": string(types.SymmetricAES256GCM)})
	require.NoError(t, err)
	require.NoError(t, storage.SaveKey(ctx, mem, attrs.CN, meta))

	enc, err := b.SymmetricEncrypter(ctx, attrs)
	require.NoError(t, err)
	require.Equal(t, "pre-upgrade-key", enc.(*awsKMSSymmetricEncrypter).keyID)

	other := *attrs
	other.TenantID = "tenant-b"
	_, err = b.SymmetricEncrypter(ctx, &other)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
}
