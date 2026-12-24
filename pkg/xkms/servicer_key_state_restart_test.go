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

package xkms

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestKeyState_SurvivesAPolicyStoreRestart proves a key's pending deletion
// lives in the go-qrdb key-policy store, not in the process: a fresh store
// over the same database still reports the key pending deletion with its
// deletion date in KeyMetadata, still refuses its use, and a cancel through
// it restores the key enabled.
func TestKeyState_SurvivesAPolicyStoreRestart(t *testing.T) {
	ctx := context.Background()
	daos := testutil.NewMemoryDAOFactory()
	svc := setupDeriveService(t)
	before, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	svc.SetKeyPolicyStore(before)
	genKey(t, svc, "", "signer", "ecdsa", 0)

	scheduled, err := svc.ScheduleKeyDeletionFor(ctx, "software", "signer", 0)
	require.NoError(t, err)
	require.NotZero(t, scheduled.DeletionDate)

	after, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	svc.SetKeyPolicyStore(after)

	md, err := svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusPendingDeletion, md.Metadata.Status)
	assert.Equal(t, scheduled.DeletionDate, md.Metadata.DeletionDate)

	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("payload")})
	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, err, &unavailable)
	assert.Equal(t, keypolicy.StatusPendingDeletion, unavailable.Status)

	_, err = svc.CancelKeyDeletionFor(ctx, "software", "signer")
	require.NoError(t, err)
	md, err = svc.GetKeyMetadata(ctx, &transport.KeyManagementRequest{Backend: "software", KeyID: "signer"})
	require.NoError(t, err)
	assert.Equal(t, transport.KeyStatusEnabled, md.Metadata.Status)
	assert.Zero(t, md.Metadata.DeletionDate)
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: "software", KeyID: "signer", Data: []byte("payload")})
	require.NoError(t, err, "a cancelled deletion restores the key's use")
}
