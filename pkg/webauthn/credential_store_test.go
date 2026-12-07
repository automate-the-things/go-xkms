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

package webauthn

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// Credentials are keyed to 8-byte qrdb user handles.
var (
	uniquenessOwner    = HandleFromUserID(1)
	uniquenessAttacker = HandleFromUserID(2)
)

// newTestCredentialStore builds the DAO credential store over factory.
func newTestCredentialStore(t *testing.T, factory *qrdbsdk.DAOFactory) *daoCredentialStore {
	t.Helper()
	cs, err := newCredentialStore(factory)
	require.NoError(t, err)
	return cs
}

// fullCredential returns a credential with every field set, so a round trip
// that drops or mangles any of them is caught. Times are UTC because a JSON
// round trip does not preserve the Local location.
func fullCredential(id string, userID []byte) *Credential {
	return &Credential{
		ID:              []byte(id),
		UserID:          userID,
		PublicKey:       []byte("cose-public-key"),
		AttestationType: "packed",
		Transport:       []protocol.AuthenticatorTransport{protocol.USB, protocol.NFC},
		Flags:           CredentialFlags{UserPresent: true, UserVerified: true, BackupEligible: true},
		Authenticator: AuthenticatorData{
			AAGUID:     []byte("0123456789abcdef"),
			SignCount:  3,
			Attachment: protocol.CrossPlatform,
		},
		CreatedAt:  time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC),
		LastUsedAt: time.Date(2026, 10, 2, 8, 30, 0, 0, time.UTC),
	}
}

// TestCredentialStore_RoundTrip proves a credential survives the DAO intact,
// and is found both by its ID and through its owner, from a second store over
// the same factory — the record is in the datastore, not in the store value.
func TestCredentialStore_RoundTrip(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	cred := fullCredential("round-trip-id", uniquenessOwner)
	require.NoError(t, newTestCredentialStore(t, factory).Save(ctx, cred))

	reader := newTestCredentialStore(t, factory)
	byID, err := reader.GetByCredentialID(ctx, cred.ID)
	require.NoError(t, err)
	assert.Equal(t, cred, byID)

	byUser, err := reader.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, byUser, 1)
	assert.Equal(t, cred, byUser[0])
}

// TestCredentialStore_GetByUserID_ScopesToOwner proves a user's lookup
// returns exactly that user's credentials, and none for a user without any.
func TestCredentialStore_GetByUserID_ScopesToOwner(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())
	// Binary IDs, including bytes that are not valid UTF-8, must survive.
	ownerIDs := [][]byte{{0x00, 0xff, 0x10}, {0xfe, 0x80}}
	for _, id := range ownerIDs {
		require.NoError(t, cs.Save(ctx, &Credential{ID: id, UserID: uniquenessOwner}))
	}
	require.NoError(t, cs.Save(ctx, &Credential{ID: []byte("other"), UserID: uniquenessAttacker}))

	owned, err := cs.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	gotIDs := make([][]byte, 0, len(owned))
	for _, c := range owned {
		gotIDs = append(gotIDs, c.ID)
	}
	assert.ElementsMatch(t, ownerIDs, gotIDs)

	none, err := cs.GetByUserID(ctx, HandleFromUserID(99))
	require.NoError(t, err)
	assert.Empty(t, none)
}

// TestCredentialStore_NotFound proves every lookup of an absent credential
// answers with the typed ErrCredentialNotFound.
func TestCredentialStore_NotFound(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())

	_, err := cs.GetByCredentialID(ctx, []byte("absent-id"))
	require.ErrorIs(t, err, ErrCredentialNotFound)
	_, err = cs.GetByCredentialID(ctx, nil)
	require.ErrorIs(t, err, ErrCredentialNotFound)
	require.ErrorIs(t, cs.Delete(ctx, []byte("absent-id")), ErrCredentialNotFound)
}

// TestCredentialStore_SaveRejectsInvalid proves a nil credential or one
// without an ID is refused before anything is written.
func TestCredentialStore_SaveRejectsInvalid(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())

	require.ErrorIs(t, cs.Save(ctx, nil), ErrInvalidCredential)
	require.ErrorIs(t, cs.Save(ctx, &Credential{UserID: uniquenessOwner}), ErrInvalidCredential)
	require.ErrorIs(t, cs.Update(ctx, nil), ErrInvalidCredential)
	require.ErrorIs(t, cs.Update(ctx, &Credential{UserID: uniquenessOwner}), ErrInvalidCredential)
}

// TestCredentialStore_RefusesDuplicateIDUnderAnotherUser is go-xkms#1295: a
// credential ID registered to one account cannot be registered again under
// another, and the owner's record survives the attempt intact.
func TestCredentialStore_RefusesDuplicateIDUnderAnotherUser(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())

	owned := &Credential{ID: []byte("shared-id"), UserID: uniquenessOwner, PublicKey: []byte("owner-key")}
	require.NoError(t, cs.Save(ctx, owned))

	hijack := &Credential{ID: []byte("shared-id"), UserID: uniquenessAttacker, PublicKey: []byte("attacker-key")}
	require.ErrorIs(t, cs.Save(ctx, hijack), ErrCredentialAlreadyExists)

	stored, err := cs.GetByCredentialID(ctx, owned.ID)
	require.NoError(t, err)
	assert.Equal(t, uniquenessOwner, stored.UserID)
	assert.Equal(t, []byte("owner-key"), stored.PublicKey)

	attackerCreds, err := cs.GetByUserID(ctx, uniquenessAttacker)
	require.NoError(t, err)
	assert.Empty(t, attackerCreds, "the refused credential must not be found under the attacker")
}

// TestCredentialStore_UpdatePersistsSignCount proves the update a login
// makes — sign counter, clone flag, last use — reaches the datastore: a
// second store over the same factory reads the new values.
func TestCredentialStore_UpdatePersistsSignCount(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	cs := newTestCredentialStore(t, factory)
	cred := fullCredential("counter-id", uniquenessOwner)
	require.NoError(t, cs.Save(ctx, cred))

	updated := fullCredential("counter-id", uniquenessOwner)
	updated.Authenticator.SignCount = 7
	updated.Authenticator.CloneWarning = true
	updated.LastUsedAt = time.Date(2026, 10, 8, 9, 0, 0, 0, time.UTC)
	require.NoError(t, cs.Update(ctx, updated))

	stored, err := newTestCredentialStore(t, factory).GetByCredentialID(ctx, cred.ID)
	require.NoError(t, err)
	assert.Equal(t, uint32(7), stored.Authenticator.SignCount)
	assert.True(t, stored.Authenticator.CloneWarning)
	assert.Equal(t, updated.LastUsedAt, stored.LastUsedAt)

	byUser, err := cs.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, byUser, 1, "an update must not add a second record")
	assert.Equal(t, uint32(7), byUser[0].Authenticator.SignCount)
}

// TestCredentialStore_UpdateRefusesOtherOwner proves an update cannot move a
// credential to another account.
func TestCredentialStore_UpdateRefusesOtherOwner(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())
	require.NoError(t, cs.Save(ctx, &Credential{ID: []byte("owned-id"), UserID: uniquenessOwner}))

	err := cs.Update(ctx, &Credential{ID: []byte("owned-id"), UserID: uniquenessAttacker})
	require.ErrorIs(t, err, ErrCredentialOwnerMismatch)

	stored, err := cs.GetByCredentialID(ctx, []byte("owned-id"))
	require.NoError(t, err)
	assert.Equal(t, uniquenessOwner, stored.UserID)
}

// TestCredentialStore_UpdateRequiresExistingCredential proves Update never
// creates.
func TestCredentialStore_UpdateRequiresExistingCredential(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())

	err := cs.Update(ctx, &Credential{ID: []byte("absent-id"), UserID: uniquenessOwner})
	require.ErrorIs(t, err, ErrCredentialNotFound)

	_, err = cs.GetByCredentialID(ctx, []byte("absent-id"))
	require.ErrorIs(t, err, ErrCredentialNotFound)
}

// TestCredentialStore_DeleteByUserID proves a user's credentials go and
// another user's stay.
func TestCredentialStore_DeleteByUserID(t *testing.T) {
	ctx := context.Background()
	cs := newTestCredentialStore(t, newTestDAOFactory())
	require.NoError(t, cs.Save(ctx, &Credential{ID: []byte("a"), UserID: uniquenessOwner}))
	require.NoError(t, cs.Save(ctx, &Credential{ID: []byte("b"), UserID: uniquenessOwner}))
	require.NoError(t, cs.Save(ctx, &Credential{ID: []byte("c"), UserID: uniquenessAttacker}))

	require.NoError(t, cs.DeleteByUserID(ctx, uniquenessOwner))

	owned, err := cs.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	assert.Empty(t, owned)
	_, err = cs.GetByCredentialID(ctx, []byte("c"))
	require.NoError(t, err, "another user's credential must survive")
}

// atomicKVStore is the conditional-write surface of go-qrdb's in-process
// store, named here so a test double can embed it and override one verb.
type atomicKVStore interface {
	qrdbsdk.KVStore
	PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error)
	CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error)
	CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error)
}

// swapLosingKV is an atomic store whose CompareAndSwap always loses the race,
// standing in for a record changed between the owner check and the write.
type swapLosingKV struct {
	atomicKVStore
}

func (k swapLosingKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	return false, nil
}

// TestCredentialStore_UpdateLosesRace proves a stale update is not applied
// when the record changed underneath it.
func TestCredentialStore_UpdateLosesRace(t *testing.T) {
	ctx := context.Background()
	kv := swapLosingKV{atomicKVStore: qrdbsdk.NewMemoryKVStore()}
	factory := qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv })
	cs := newTestCredentialStore(t, factory)

	cred := &Credential{ID: []byte("raced-id"), UserID: uniquenessOwner}
	require.NoError(t, cs.Save(ctx, cred))

	cred.Authenticator.SignCount = 9
	require.ErrorIs(t, cs.Update(ctx, cred), ErrCredentialUpdateConflict)

	stored, err := cs.GetByCredentialID(ctx, cred.ID)
	require.NoError(t, err)
	assert.Zero(t, stored.Authenticator.SignCount)
}

// plainKV exposes only the plain KVStore verbs of the in-process store:
// embedding the interface promotes nothing else.
type plainKV struct {
	qrdbsdk.KVStore
}

// TestCredentialStore_RequiresAtomicStore proves a store without atomic
// conditional writes is refused rather than degraded to a racy
// read-then-write, and nothing is written.
func TestCredentialStore_RequiresAtomicStore(t *testing.T) {
	ctx := context.Background()
	kv := plainKV{KVStore: qrdbsdk.NewMemoryKVStore()}
	factory := qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv })
	cs := newTestCredentialStore(t, factory)

	err := cs.Save(ctx, &Credential{ID: []byte("id"), UserID: uniquenessOwner})
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrCredentialAlreadyExists)

	_, err = cs.GetByCredentialID(ctx, []byte("id"))
	require.ErrorIs(t, err, ErrCredentialNotFound)
}

// TestNewCredentialStore_NilFactory proves the store cannot be built without
// the injected factory.
func TestNewCredentialStore_NilFactory(t *testing.T) {
	_, err := newCredentialStore(nil)
	require.ErrorIs(t, err, dao.ErrNilFactory)
}

// pastClaimLease returns a clock that reads after every first-credential
// claim lease taken now has expired.
func pastClaimLease() func() time.Time {
	return func() time.Time { return time.Now().Add(firstCredentialClaimLease + time.Minute) }
}

// TestCredentialStore_CrashedFirstCredentialClaimIsRecovered is the Codex
// round-4 P1 fault/restart regression (ruling 952): a ceremony claims the
// account's first credential and crashes before the credential save — it
// neither commits nor releases. A restarted store over the same datastore,
// after the claim's lease, can claim again and enrol the first credential;
// the orphan claim does not block the account for ever.
func TestCredentialStore_CrashedFirstCredentialClaimIsRecovered(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	_, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	// crash: the claim is never committed nor released.

	restarted := newTestCredentialStore(t, factory)
	_, err = restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "a claim inside its lease may belong to a live ceremony")

	restarted.now = pastClaimLease()
	claim, err := restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err, "an expired, uncommitted claim must not block the account")
	cred := &Credential{ID: []byte("recovered-id"), UserID: uniquenessOwner}
	require.NoError(t, claim.Save(ctx, cred))
	require.NoError(t, claim.Commit(ctx, cred))

	owned, err := restarted.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1)

	_, err = restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "a committed claim is never recovered")
}

// TestCredentialStore_CrashedPIVActivationClaimIsRecovered: a PIV activation
// commits the claim without a credential and the process exits before its
// certificate binding commits. After the lease a restarted store recovers the
// claim, so a later enrolment is not refused for ever; a finalized one is kept.
func TestCredentialStore_CrashedPIVActivationClaimIsRecovered(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	claim, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, claim.Commit(ctx, nil))
	// crash: the certificate binding never commits and the claim is not finalized.

	restarted := newTestCredentialStore(t, factory)
	_, err = restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "an activation inside its lease may still be binding")

	restarted.now = pastClaimLease()
	recovered, err := restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err, "an expired activation claim without a credential must not block the account")
	require.NoError(t, recovered.Commit(ctx, nil))
	require.NoError(t, recovered.Finalize(ctx))

	_, err = restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "a finalized activation claim is never recovered")
	require.ErrorIs(t, claim.Finalize(ctx), ErrFirstCredentialClaimed, "the crashed activation's claim was recovered")
}

// TestCredentialStore_ActivationReclaimsRecoveredClaim: an activation whose
// claim lease ran out and was recovered by another ceremony, and whose
// activation still committed, reclaims the claim; the recoverer's
// credential is no longer readable and the claim stays final.
func TestCredentialStore_ActivationReclaimsRecoveredClaim(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("taken-over-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))

	require.ErrorIs(t, activation.Finalize(ctx), ErrFirstCredentialClaimed)
	require.NoError(t, activation.Reclaim(ctx))

	owned, err := other.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Empty(t, owned, "the recoverer's credential lost the claim")
	_, err = other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "the reclaimed claim is final")
}

// TestCredentialStore_FenceHidesRecoveredCredentialBeforeActivation: an
// activation fences the claim a recoverer committed its credential under
// BEFORE the activation commits, so that credential is never readable once
// the account is active; the fenced claim keeps a lease until Finalize.
func TestCredentialStore_FenceHidesRecoveredCredentialBeforeActivation(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("taken-over-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))

	require.NoError(t, activation.Fence(ctx))
	owned, err := newTestCredentialStore(t, factory).GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Empty(t, owned, "the fenced recoverer's credential is not readable before the activation commits")

	fresh := newTestCredentialStore(t, factory)
	_, err = fresh.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "the fenced claim holds a fresh lease")

	require.NoError(t, activation.Finalize(ctx))
	fresh.now = pastClaimLease()
	_, err = fresh.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "the finalized fence is never recovered")
}

// A fence guards an activation write that may still commit after its lease
// runs out: a claim recovered from an expired fence stays a fence, so no
// credential is ever committed (and readable) under it, while an activation
// that stores no credential may still recover it.
func TestCredentialStore_ExpiredFenceNeverCommitsACredential(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))
	require.NoError(t, activation.Fence(ctx))
	// The guarded activation write is delayed past the fence's lease.

	enrolment := newTestCredentialStore(t, factory)
	enrolment.now = pastClaimLease()
	recovered, err := enrolment.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("after-fence-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.ErrorIs(t, recovered.Commit(ctx, cred), ErrFirstCredentialClaimed,
		"a credential is never committed under a claim recovered from an expired fence")

	owned, err := newTestCredentialStore(t, factory).GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Empty(t, owned, "the late fence's activation may still commit: no passkey is readable")

	retry := newTestCredentialStore(t, factory)
	retry.now = func() time.Time { return pastClaimLease()().Add(2 * firstCredentialClaimLease) }
	again, err := retry.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err, "an activation without a credential still recovers the expired fence")
	require.NoError(t, again.Commit(ctx, nil))
	require.NoError(t, again.Fence(ctx))
	require.NoError(t, again.Finalize(ctx))
}

// TestCredentialStore_ReleaseAfterFenceRestoresDisplacedClaim: an
// activation that fenced another ceremony's claim and then failed to commit
// gives that claim back, so the other ceremony's credential is readable
// again.
func TestCredentialStore_ReleaseAfterFenceRestoresDisplacedClaim(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("winner-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))

	require.NoError(t, activation.Fence(ctx))
	require.NoError(t, activation.Release(ctx))

	owned, err := newTestCredentialStore(t, factory).GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1, "the displaced ceremony's credential is readable again")
}

// Codex P0 on #2296: a lookup between Fence and Release sees the fence's
// token, which is not final yet; it must not delete the credential of the
// claim the fence displaced, so Release can make it readable again.
func TestCredentialStore_LookupDuringFenceKeepsDisplacedCredential(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("winner-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))

	require.NoError(t, activation.Fence(ctx))
	_, err = newTestCredentialStore(t, factory).GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Release(ctx))

	owned, err := newTestCredentialStore(t, factory).GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1, "a lookup under the fence must not delete the displaced credential")
}

// Codex P1 on #2296: an account that already holds a credential saved
// outside any claim has its first credential; creating the first claim
// record for it is refused, not won.
func TestCredentialStore_FirstClaimRefusedWhenCredentialExists(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	store := newTestCredentialStore(t, factory)
	require.NoError(t, store.Save(ctx, &Credential{ID: []byte("existing-id"), UserID: uniquenessOwner}))

	_, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed)

	owned, err := store.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1, "the refused claim leaves the existing credential readable")
}

// TestCredentialStore_UpdatedCredentialStaysClaimBound: an Update of a
// claimed credential keeps its claim, so a later Reclaim still hides it.
func TestCredentialStore_UpdatedCredentialStaysClaimBound(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("updated-claimed-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))

	used := &Credential{ID: cred.ID, UserID: uniquenessOwner}
	used.Authenticator.SignCount = 3
	require.NoError(t, other.Update(ctx, used))

	require.NoError(t, activation.Reclaim(ctx))

	owned, err := other.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Empty(t, owned, "an updated credential keeps its claim and loses it on Reclaim")
	_, err = other.GetByCredentialID(ctx, cred.ID)
	require.ErrorIs(t, err, ErrCredentialNotFound)
}

// TestCredentialStore_LostClaimCredentialRemovedOnRead: a ceremony whose
// claim another method won stops before removing its credential. The
// credential cannot authenticate, and the read that finds it removes it.
func TestCredentialStore_LostClaimCredentialRemovedOnRead(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()

	activation, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, activation.Commit(ctx, nil))

	other := newTestCredentialStore(t, factory)
	other.now = pastClaimLease()
	recovered, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	cred := &Credential{ID: []byte("orphaned-id"), UserID: uniquenessOwner}
	require.NoError(t, recovered.Save(ctx, cred))
	require.NoError(t, recovered.Commit(ctx, cred))
	require.NoError(t, activation.Reclaim(ctx))
	// crash: the losing ceremony never removes its credential.

	restarted := newTestCredentialStore(t, factory)
	_, err = restarted.GetByCredentialID(ctx, cred.ID)
	require.ErrorIs(t, err, ErrCredentialNotFound, "the losing credential cannot authenticate")
	_, err = restarted.getRaw(credentialScope(ctx), cred.ID)
	require.ErrorIs(t, err, ErrCredentialNotFound, "the read removed the losing credential")
}

// TestCredentialStore_RecoveredClaimFencesSlowClaimer proves the fence: a
// live claimer slower than its lease, whose claim another ceremony
// recovered, loses at commit, and the credential it saved is removed — the
// account ends with exactly the recoverer's first credential.
func TestCredentialStore_RecoveredClaimFencesSlowClaimer(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	slow := newTestCredentialStore(t, factory)
	slowClaim, err := slow.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)

	recoverer := newTestCredentialStore(t, factory)
	recoverer.now = pastClaimLease()
	claim, err := recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	won := &Credential{ID: []byte("recoverer-id"), UserID: uniquenessOwner}
	require.NoError(t, claim.Save(ctx, won))
	require.NoError(t, claim.Commit(ctx, won))

	late := &Credential{ID: []byte("slow-id"), UserID: uniquenessOwner}
	require.NoError(t, slowClaim.Save(ctx, late))
	require.ErrorIs(t, slowClaim.Commit(ctx, late), ErrFirstCredentialClaimed)

	owned, err := slow.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1)
	assert.Equal(t, won.ID, owned[0].ID)
}

// TestCredentialStore_StaleClaimerCrashAfterSaveLeavesNoCredential: a slow
// claimer whose claim was recovered saves its credential and crashes before
// Commit, so its cleanup never runs. A restarted store must still expose
// only the recoverer's credential, whether the recoverer has committed or
// is still mid-ceremony (Codex round-5 P1, ruling 968).
func TestCredentialStore_StaleClaimerCrashAfterSaveLeavesNoCredential(t *testing.T) {
	ctx := context.Background()
	won := &Credential{ID: []byte("recoverer-id"), UserID: uniquenessOwner}
	late := &Credential{ID: []byte("slow-id"), UserID: uniquenessOwner}

	assertOnlyWinner := func(t *testing.T, s *daoCredentialStore) {
		t.Helper()
		owned, err := s.GetByUserID(ctx, uniquenessOwner)
		require.NoError(t, err)
		require.Len(t, owned, 1)
		assert.Equal(t, won.ID, owned[0].ID)
		_, err = s.GetByCredentialID(ctx, late.ID)
		require.ErrorIs(t, err, ErrCredentialNotFound)
		got, err := s.GetByCredentialID(ctx, won.ID)
		require.NoError(t, err)
		assert.Equal(t, won.ID, got.ID)
		_, err = s.ClaimFirstCredential(ctx, uniquenessOwner)
		require.ErrorIs(t, err, ErrFirstCredentialClaimed, "the account keeps its committed first credential")
	}

	t.Run("recoverer committed first", func(t *testing.T) {
		factory := newTestDAOFactory()
		slow := newTestCredentialStore(t, factory)
		slowClaim, err := slow.ClaimFirstCredential(ctx, uniquenessOwner)
		require.NoError(t, err)

		recoverer := newTestCredentialStore(t, factory)
		recoverer.now = pastClaimLease()
		claim, err := recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
		require.NoError(t, err)
		require.NoError(t, claim.Save(ctx, won))
		require.NoError(t, claim.Commit(ctx, won))

		require.NoError(t, slowClaim.Save(ctx, late))
		// crash: the slow claimer never reaches Commit or its cleanup.

		restarted := newTestCredentialStore(t, factory)
		restarted.now = pastClaimLease()
		assertOnlyWinner(t, restarted)
		require.ErrorIs(t, restarted.Update(ctx, late), ErrCredentialNotFound)
	})

	t.Run("recoverer still pending", func(t *testing.T) {
		factory := newTestDAOFactory()
		slow := newTestCredentialStore(t, factory)
		slowClaim, err := slow.ClaimFirstCredential(ctx, uniquenessOwner)
		require.NoError(t, err)

		recoverer := newTestCredentialStore(t, factory)
		recoverer.now = pastClaimLease()
		claim, err := recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
		require.NoError(t, err)

		require.NoError(t, slowClaim.Save(ctx, late))
		// crash: the slow claimer never reaches Commit or its cleanup.

		restarted := newTestCredentialStore(t, factory)
		owned, err := restarted.GetByUserID(ctx, uniquenessOwner)
		require.NoError(t, err)
		require.Empty(t, owned, "a stale claimer's credential is never readable")
		_, err = restarted.GetByCredentialID(ctx, late.ID)
		require.ErrorIs(t, err, ErrCredentialNotFound)

		require.NoError(t, claim.Save(ctx, won))
		require.NoError(t, claim.Commit(ctx, won))
		assertOnlyWinner(t, restarted)
	})
}

// TestCredentialStore_ExpiredClaimWithCredentialIsNotRecovered proves a
// ceremony that saved the credential but crashed before committing does not
// let a second first credential in: the account already has a credential.
func TestCredentialStore_ExpiredClaimWithCredentialIsNotRecovered(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	crashed := newTestCredentialStore(t, factory)
	claim, err := crashed.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	saved := &Credential{ID: []byte("saved-id"), UserID: uniquenessOwner}
	require.NoError(t, claim.Save(ctx, saved))

	restarted := newTestCredentialStore(t, factory)
	restarted.now = pastClaimLease()
	_, err = restarted.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed)

	// The crashed claimer's own claim is rolled forward: its credential is
	// the account's first.
	owned, err := restarted.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1)
	assert.Equal(t, saved.ID, owned[0].ID)
}

// TestCredentialStore_CommitAfterRollForwardKeepsCredential: a ceremony that
// saved its credential and stalled past its lease, whose claim another
// ClaimFirstCredential rolled forward to committed, keeps its passkey when
// its own Commit resumes.
func TestCredentialStore_CommitAfterRollForwardKeepsCredential(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	stalled := newTestCredentialStore(t, factory)
	claim, err := stalled.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	saved := &Credential{ID: []byte("stalled-id"), UserID: uniquenessOwner}
	require.NoError(t, claim.Save(ctx, saved))

	recoverer := newTestCredentialStore(t, factory)
	recoverer.now = pastClaimLease()
	_, err = recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed)

	require.NoError(t, claim.Commit(ctx, saved))

	owned, err := stalled.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1)
	assert.Equal(t, saved.ID, owned[0].ID)
}

// TestCredentialStore_ReleaseLeavesARecoveredClaim proves a slow claimer's
// release cannot delete the claim another ceremony recovered from it.
func TestCredentialStore_ReleaseLeavesARecoveredClaim(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	slowClaim, err := newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)

	recoverer := newTestCredentialStore(t, factory)
	recoverer.now = pastClaimLease()
	_, err = recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)

	require.NoError(t, slowClaim.Release(ctx))
	_, err = newTestCredentialStore(t, factory).ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "the recoverer's live claim must survive the slow release")
}

// claimRaceKV runs hook once, at the first claim access after a credential
// was deleted: the point where a cleanup's scan is done and its claim drop
// has not yet happened.
type claimRaceKV struct {
	atomicKVStore
	armed bool
	hook  func()
}

func (kv *claimRaceKV) fire(key string) {
	if kv.armed && kv.hook != nil && strings.Contains(key, firstCredentialClaimEntityType) {
		hook := kv.hook
		kv.hook = nil
		hook()
	}
}

func (kv *claimRaceKV) arm(key string) {
	if strings.Contains(key, credentialEntityType) && !strings.Contains(key, firstCredentialClaimEntityType) {
		kv.armed = true
	}
}

func (kv *claimRaceKV) Get(ctx context.Context, key string) ([]byte, error) {
	kv.fire(key)
	return kv.atomicKVStore.Get(ctx, key)
}

func (kv *claimRaceKV) Delete(ctx context.Context, key string) error {
	kv.arm(key)
	return kv.atomicKVStore.Delete(ctx, key)
}

func (kv *claimRaceKV) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	kv.arm(key)
	kv.fire(key)
	return kv.atomicKVStore.CompareAndDelete(ctx, key, expected)
}

// A cleanup that raced another one never drops the replacement claim an
// enrolment committed between its scan and its claim drop.
func TestCredentialStore_StaleCleanupKeepsReplacementClaim(t *testing.T) {
	for name, cleanup := range map[string]func(context.Context, *daoCredentialStore) error{
		"Delete": func(ctx context.Context, cs *daoCredentialStore) error {
			return cs.Delete(ctx, []byte("first-id"))
		},
		"DeleteByUserID": func(ctx context.Context, cs *daoCredentialStore) error {
			return cs.DeleteByUserID(ctx, uniquenessOwner)
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			kv := &claimRaceKV{atomicKVStore: qrdbsdk.NewMemoryKVStore()}
			factory := qrdbsdk.NewDAOFactory(func(uint64) qrdbsdk.KVStore { return kv })
			stale := newTestCredentialStore(t, factory)
			other := newTestCredentialStore(t, factory)

			first := &Credential{ID: []byte("first-id"), UserID: uniquenessOwner}
			claim, err := stale.ClaimFirstCredential(ctx, uniquenessOwner)
			require.NoError(t, err)
			require.NoError(t, claim.Save(ctx, first))
			require.NoError(t, claim.Commit(ctx, first))

			replacement := &Credential{ID: []byte("replacement-id"), UserID: uniquenessOwner}
			fired := false
			kv.hook = func() {
				fired = true
				// Another cleanup drops the claim, then an enrolment commits
				// the replacement under a fresh claim.
				require.NoError(t, other.DeleteByUserID(ctx, uniquenessOwner))
				next, err := other.ClaimFirstCredential(ctx, uniquenessOwner)
				require.NoError(t, err)
				require.NoError(t, next.Save(ctx, replacement))
				require.NoError(t, next.Commit(ctx, replacement))
			}

			require.NoError(t, cleanup(ctx, stale))
			require.True(t, fired)

			owned, err := other.GetByUserID(ctx, uniquenessOwner)
			require.NoError(t, err)
			require.Len(t, owned, 1, "the replacement credential stays readable")
			assert.Equal(t, replacement.ID, owned[0].ID)
		})
	}
}

// TestFinishRegistration_RefusesCredentialOwnedByAnotherAccount drives the
// attack end to end: a credential ID already enrolled on one account cannot
// be enrolled on a second account through a real ceremony.
func TestFinishRegistration_RefusesCredentialOwnedByAnotherAccount(t *testing.T) {
	f := newEnrollFixture(t, true)
	ctx := context.Background()
	victim, credential := f.enroll(t, "victim@example.com")

	options, sessionID, err := f.svc.BeginRegistration(ctx, "attacker@example.com", "Attacker")
	require.NoError(t, err)
	_, err = f.attest(t, options, sessionID, credential)
	require.ErrorIs(t, err, ErrCredentialAlreadyExists)

	stored, err := f.creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)
	assert.Equal(t, victim.WebAuthnID(), stored.UserID, "the credential must stay with its owner")
}
