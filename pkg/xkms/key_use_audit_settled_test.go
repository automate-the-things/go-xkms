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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// TestKeyUseAudit_LostSwapEndsOnTheSettledDecision pins that a use decided
// as allowed, whose charge then loses its conditional write to another
// instance's revocation, ends the trail on the refusal the retry settles:
// the use's final event is a denial, never the allow written first.
func TestKeyUseAudit_LostSwapEndsOnTheSettledDecision(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &beforeWriteKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	svc.SetKeyPolicyStore(storeA)
	storeSymmetricKey(t, svc, "kdf-settled")
	call := func() error {
		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
			Backend: "software", KeyID: "kdf-settled", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
		})
		return err
	}
	require.NoError(t, call())

	kv.hook = func() {
		r, found, err := storeB.Load(ctx, "", "software", "kdf-settled")
		require.NoError(t, err)
		require.True(t, found)
		r.Status = keypolicy.StatusRevoked
		require.NoError(t, storeB.Put(ctx, "", r))
	}
	kv.armed.Store(true)
	before := len(keyUseEvents(rec, "kdf-settled"))

	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, call(), &unavailable)
	events := keyUseEvents(rec, "kdf-settled")[before:]
	require.NotEmpty(t, events)
	last := events[len(events)-1]
	assert.Equal(t, audit.OutcomeDeny, last.Outcome, "the trail ends on the settled refusal")
	assert.Equal(t, KeyUseReasonKeyUnavailable, last.Details["reason"])
}

// TestKeyUseAudit_DeletionClaimIsAnAuditedDenial pins that a whole-key
// deletion claim refuses a use as a key-unavailable denial with its own
// event, and charges nothing to the key.
func TestKeyUseAudit_DeletionClaimIsAnAuditedDenial(t *testing.T) {
	ctx := context.Background()
	store, err := keypolicy.NewStore(dao.NewStoreFactory(qrdbsdk.NewMemoryKVStore()))
	require.NoError(t, err)
	svc := setupDeriveService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	svc.SetKeyPolicyStore(store)
	storeSymmetricKey(t, svc, "kdf-claimed")
	call := func() error {
		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
			Backend: "software", KeyID: "kdf-claimed", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
		})
		return err
	}
	require.NoError(t, call())

	claimed, found, err := store.Load(ctx, "", "software", "kdf-claimed")
	require.NoError(t, err)
	require.True(t, found)
	claimed.Deleting = true
	claimed.DeletingVersion = 0
	require.NoError(t, store.Put(ctx, "", claimed))
	before := len(keyUseEvents(rec, "kdf-claimed"))

	require.ErrorIs(t, call(), ErrKeyDeletionInProgress)
	events := keyUseEvents(rec, "kdf-claimed")[before:]
	require.Len(t, events, 1, "the refused use has one event")
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonKeyUnavailable, events[0].Details["reason"])

	after, _, err := store.Load(ctx, "", "software", "kdf-claimed")
	require.NoError(t, err)
	assert.Equal(t, claimed.Usage, after.Usage, "the refused use charged nothing")

	// A claim's refusal whose event cannot be written fails with the write.
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: assert.AnError})
	require.ErrorIs(t, call(), assert.AnError)
}
