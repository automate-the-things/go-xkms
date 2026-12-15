// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package webauthn

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTenantCredentialStore_KeepsLegacyCredentials proves a tenant relying
// party writes new credentials to its tenant store, still reads, updates and
// deletes a credential stored in the shared table before, and refuses to
// register an ID either store holds.
func TestTenantCredentialStore_KeepsLegacyCredentials(t *testing.T) {
	ctx := context.Background()
	sharedFactory, tenantFactory := newTestDAOFactory(), newTestDAOFactory()
	shared := newTestCredentialStore(t, sharedFactory)
	require.NoError(t, shared.Save(ctx, &Credential{ID: []byte("old"), UserID: uniquenessOwner}))

	_, store, err := NewQRDBUserStoreAdapter(QRDBUserStoreOptions{
		Users: newFakeUserClient(), DAOFactory: tenantFactory, LegacyDAOFactory: sharedFactory, TenantID: "tenant-b",
	})
	require.NoError(t, err)
	require.NoError(t, store.Save(ctx, &Credential{ID: []byte("new"), UserID: uniquenessOwner}))
	require.ErrorIs(t, store.Save(ctx, &Credential{ID: []byte("old"), UserID: uniquenessAttacker}), ErrCredentialAlreadyExists)

	_, err = shared.GetByCredentialID(ctx, []byte("new"))
	require.ErrorIs(t, err, ErrCredentialNotFound, "a new credential must not reach the shared table")
	got, err := store.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, got, 2)

	old, err := store.GetByCredentialID(ctx, []byte("old"))
	require.NoError(t, err)
	old.Authenticator.SignCount = 4
	require.NoError(t, store.Update(ctx, old))
	stored, err := shared.GetByCredentialID(ctx, []byte("old"))
	require.NoError(t, err)
	require.Equal(t, uint32(4), stored.Authenticator.SignCount)

	require.NoError(t, store.DeleteByUserID(ctx, uniquenessOwner))
	got, err = store.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Empty(t, got)
}
