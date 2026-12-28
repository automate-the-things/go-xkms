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
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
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

// TestKeyUseAudit_LostSwapToARotationIsRefused pins that a use decided for
// one version, whose charge then loses its conditional write to another
// instance's rotation, is refused as a use of a version no longer current:
// the trail ends on that denial and the new version is charged nothing.
func TestKeyUseAudit_LostSwapToARotationIsRefused(t *testing.T) {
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
	storeSymmetricKey(t, svc, "kdf-rotated")
	call := func() error {
		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
			Backend: "software", KeyID: "kdf-rotated", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
		})
		return err
	}
	require.NoError(t, call())

	var rotated keypolicy.Usage
	kv.hook = func() {
		// Another instance (its own policy store, so its own lock) rotates
		// the key after this use was decided and before its charge lands.
		svc.SetKeyPolicyStore(storeB)
		defer svc.SetKeyPolicyStore(storeA)
		require.Equal(t, uint32(2), rotate(t, svc, "", "kdf-rotated"))
		r, found, err := storeB.Load(ctx, "", "software", "kdf-rotated")
		require.NoError(t, err)
		require.True(t, found)
		rotated = r.Usage
	}
	kv.armed.Store(true)
	before := len(keyUseEvents(rec, "kdf-rotated"))

	var missing *KeyVersionMissingError
	require.ErrorAs(t, call(), &missing)
	events := keyUseEvents(rec, "kdf-rotated")[before:]
	require.Len(t, events, 2, "the decided allow, then the settled refusal")
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
	assert.Equal(t, "1", events[0].Details["version"], "the use was decided for version 1")
	assert.Equal(t, audit.OutcomeDeny, events[1].Outcome, "the trail ends on the settled refusal")
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[1].Details["reason"])
	assert.Equal(t, "1", events[1].Details["version"], "the refusal names the version the use was decided for")

	after, _, err := storeB.Load(ctx, "", "software", "kdf-rotated")
	require.NoError(t, err)
	assert.Equal(t, uint32(2), after.Usage.Version)
	assert.Equal(t, rotated, after.Usage, "the refused use charged nothing to the new version")
}

// TestKeyUseAudit_RefusedLateAEADChargeEndsOnADenial pins that when two
// encryptions requesting an unauthenticated mode both pass the up-front
// check for the last AEAD operation, and both backends ran their AEAD, the
// late charge that loses is written as that use's final event, a
// safety-limit denial, while the accepted late charge writes no event.
func TestKeyUseAudit_RefusedLateAEADChargeEndsOnADenial(t *testing.T) {
	ctx := context.Background()
	svc := keyManagementService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 1})
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(ctx, "software", "aead")
	require.NoError(t, err)

	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterCheck, 1))
	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterCheck, 1))
	checked := len(keyUseEvents(rec, "aead"))
	require.Equal(t, 2, checked, "each use was decided and written once")
	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterLate, 1))
	require.Len(t, keyUseEvents(rec, "aead"), checked, "an accepted late charge writes no event")

	var limit *keypolicy.SafetyLimitError
	require.ErrorAs(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterLate, 1), &limit)
	events := keyUseEvents(rec, "aead")[checked:]
	require.Len(t, events, 1, "the refused late charge is the use's final event")
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonSafetyLimit, events[0].Details["reason"])
	assert.Equal(t, "1", events[0].Details["version"])

	// A refusal whose event cannot be written fails with the write.
	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: assert.AnError})
	require.ErrorIs(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterLate, 1), assert.AnError)
}

// TestKeyUseAudit_LateAEADChargeAfterRotationIsRefused is finding 11 of the
// Codex round-3 review on #2462: a late AEAD charge of an encryption that
// ran on version 1, landing after the key was rotated to version 2, is
// refused and recorded against version 1, never charged to version 2.
func TestKeyUseAudit_LateAEADChargeAfterRotationIsRefused(t *testing.T) {
	ctx := context.Background()
	svc := keyManagementService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	_, err := svc.SetKeySafety(ctx, &transport.SetKeySafetyRequest{Backend: "software", KeyID: "aead", MaxOperations: 10})
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(ctx, "software", "aead")
	require.NoError(t, err)

	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterCheck, 1))
	ran := k.record.Current
	require.Equal(t, uint32(1), ran)
	require.Equal(t, uint32(2), rotate(t, svc, "", "aead"))
	rotated, _, err := svc.KeyPolicyStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	before := len(keyUseEvents(rec, "aead"))

	var missing *KeyVersionMissingError
	require.ErrorAs(t, svc.meterLateAt(ctx, k, keypolicy.OpEncrypt, ran, 1), &missing)
	events := keyUseEvents(rec, "aead")[before:]
	require.Len(t, events, 1, "the refused late charge is the use's final event")
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])
	assert.Equal(t, "1", events[0].Details["version"], "the event names the version that encrypted")

	after, _, err := svc.KeyPolicyStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.Equal(t, rotated.Usage, after.Usage, "the new version is charged nothing for the old one's invocation")

	// A late charge of the current version is still accepted silently.
	k2, err := svc.resolveKeyIn(ctx, "software", "aead")
	require.NoError(t, err)
	require.NoError(t, svc.meterLateAt(ctx, k2, keypolicy.OpEncrypt, 2, 1))
	require.Len(t, keyUseEvents(rec, "aead"), before+1)
}

// TestKeyUseAudit_LateAEADChargeRetryReadsTheCommittedVersion pins that a
// late charge which loses its conditional write reads the committed version
// again: another instance recorded version 2 meanwhile and has not moved the
// policy record to it, so the record and the cached key still name version 1.
func TestKeyUseAudit_LateAEADChargeRetryReadsTheCommittedVersion(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &beforeWriteKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)
	svc := keyManagementService(t)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	svc.SetKeyPolicyStore(storeA)
	k, err := svc.resolveKeyIn(ctx, "software", "aead")
	require.NoError(t, err)
	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterCheck, 1))
	before := len(keyUseEvents(rec, "aead"))

	var written keypolicy.Usage
	kv.hook = func() {
		// Without a policy store the rotation records its version only.
		svc.SetKeyPolicyStore(nil)
		defer svc.SetKeyPolicyStore(storeA)
		require.Equal(t, uint32(2), rotate(t, svc, "", "aead"))
		r, found, err := storeB.Load(ctx, "", "software", "aead")
		require.NoError(t, err)
		require.True(t, found)
		require.Equal(t, uint32(1), r.Usage.Version)
		r.Usage.Uses++ // another instance's use: the late charge's write loses
		require.NoError(t, storeB.Put(ctx, "", r))
		written = r.Usage
	}
	kv.armed.Store(true)

	var missing *KeyVersionMissingError
	require.ErrorAs(t, svc.meterLateAt(ctx, k, keypolicy.OpEncrypt, 1, 1), &missing)
	assert.Equal(t, uint32(1), missing.Version)
	events := keyUseEvents(rec, "aead")[before:]
	require.Len(t, events, 1, "the refused late charge is the use's final event")
	assert.Equal(t, audit.OutcomeDeny, events[0].Outcome)
	assert.Equal(t, KeyUseReasonVersionUnavailable, events[0].Details["reason"])
	assert.Equal(t, "1", events[0].Details["version"])
	after, _, err := storeB.Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.Equal(t, written, after.Usage, "nothing is charged")
}

// unreadableKV fails every read while failing is set.
type unreadableKV struct {
	*qrdbsdk.MemoryKVStore
	failing atomic.Bool
}

func (s *unreadableKV) Get(ctx context.Context, key string) ([]byte, error) {
	if s.failing.Load() {
		return nil, assert.AnError
	}
	return s.MemoryKVStore.Get(ctx, key)
}

// TestMeterLateAt_UnreadableVersionRecordRefuses pins that a late charge
// whose version record cannot be read is refused, and charges nothing.
func TestMeterLateAt_UnreadableVersionRecordRefuses(t *testing.T) {
	ctx := context.Background()
	svc := keyManagementService(t)
	kv := &unreadableKV{MemoryKVStore: qrdbsdk.NewMemoryKVStore()}
	versions, err := keyversion.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)
	k, err := svc.resolveKeyIn(ctx, "software", "aead")
	require.NoError(t, err)
	require.NoError(t, svc.meterKeyUse(ctx, k, keypolicy.OpEncrypt, meterCheck, 1))
	before, _, err := svc.KeyPolicyStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)

	kv.failing.Store(true)
	require.ErrorIs(t, svc.meterLateAt(ctx, k, keypolicy.OpEncrypt, 1, 1), assert.AnError)
	after, _, err := svc.KeyPolicyStore().Load(ctx, "", "software", "aead")
	require.NoError(t, err)
	assert.Equal(t, before.Usage, after.Usage, "the refused charge moves no counter")

	kv.failing.Store(false)
	require.NoError(t, svc.meterLateAt(ctx, k, keypolicy.OpEncrypt, 1, 1))
}
