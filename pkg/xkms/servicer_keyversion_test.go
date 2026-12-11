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

package xkms

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
)

// A DeleteKey and a regeneration of the same key ID that race a retirement
// must not lose the replacement: the retirement's delete of the retired
// version's material runs under the key lock that DeleteKey also takes.
func TestRetireKeyVersion_DeleteRecreateNeverLosesTheReplacement(t *testing.T) {
	ctx := context.Background()
	base := setupDeriveService(t)
	shared, err := base.LookupBackend("software")
	require.NoError(t, err)
	hook := &deleteHookBackend{Backend: shared}
	svc, err := NewService(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: map[string]Backend{"software": hook}, DefaultBackend: "software"})
	require.NoError(t, err)
	store, err := keyversion.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc.SetKeyVersionStore(store)
	withKeyPolicyStore(t, svc)

	genKey(t, svc, "", "k", "ed25519", 0)
	require.Equal(t, uint32(2), rotate(t, svc, "", "k"))

	done := make(chan error, 1)
	hook.beforeDelete = func(context.Context) {
		go func() {
			// The delete may fail on a version the retirement already removed;
			// the regeneration below proves every version is gone.
			_ = svc.DeleteKey(ctx, "software", "k")
			_, _ = svc.PurgeAllDueKeys(ctx, time.Now().Add(keypolicy.DefaultDeletionWindow+time.Minute))
			_, err := svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
				Backend: "software", KeyID: "k", KeyType: "signing", Algorithm: "ed25519",
			})
			done <- err
		}()
		select {
		case err := <-done:
			done <- err
		case <-time.After(500 * time.Millisecond):
		}
	}

	_, err = svc.RetireKeyVersion(ctx, &transport.KeyVersionRequest{Backend: "software", KeyID: "k", Version: 1})
	require.NoError(t, err)

	select {
	case err := <-done:
		require.NoError(t, err, "the replacement key is generated")
	case <-time.After(30 * time.Second):
		t.Fatal("the racing DeleteKey and GenerateKey never finished")
	}
	_, err = findKeyAttrs(ctx, shared, keyversion.Name("k", 1))
	assert.NoError(t, err, "the replacement key keeps its key material")
}
