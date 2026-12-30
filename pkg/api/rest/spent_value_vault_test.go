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

//go:build vault

package rest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/vault"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// followerStorage is a metadata store on a node that is not the leader: it
// reads, and refuses to write.
type followerStorage struct {
	storage.Backend
}

func (followerStorage) Put(context.Context, string, []byte) error { return errNotLeaderTest() }

// TestImportKey_KeyInVaultNamesNoLeader checks an import on a follower that
// created the key in Vault and could not save its metadata: Vault would refuse
// the repeat, so the answer is a conflict that names no leader.
func TestImportKey_KeyInVaultNamesNoLeader(t *testing.T) {
	var imports atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/transit/keys/k/import" {
			imports.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	b, err := vault.NewBackend(&vault.Config{
		Address: server.URL, Token: "test-token", TransitPath: "transit",
		KeyStorage: followerStorage{Backend: storage.New()}, CertStorage: storage.New(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	ks := setupImportExportTestService(t, "test-backend")
	ks.backend.ImportKeyFunc = func(_ *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
		return b.ImportKey(t.Context(), &types.KeyAttributes{
			CN: "k", KeyType: backend.KEY_TYPE_SECRET, StoreType: backend.STORE_VAULT,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
		}, wrapped)
	}

	rec := postToFollower(http.HandlerFunc(newTestHandlerContext().ImportKeyHandler), "/",
		`{"backend": "test-backend", "key_id": "k", "key_type": "rsa", "wrapped_key": "dGVzdA==", "algorithm": "RSAES_OAEP_SHA_256"}`)
	assertStartAgain(t, rec)
	assert.Equal(t, int32(1), imports.Load())
}
