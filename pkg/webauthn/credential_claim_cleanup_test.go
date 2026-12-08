package webauthn

import (
	"context"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pausingClaimDAO runs afterRead once, after the first claim read returns a
// claim, before the caller acts on it.
type pausingCredentialDAO struct {
	qrdbsdk.GenericDAO[*credentialEntity]
	once        sync.Once
	afterDelete func()
}

func (p *pausingCredentialDAO) Delete(ctx context.Context, e *credentialEntity) error {
	err := p.GenericDAO.Delete(ctx, e)
	if err == nil {
		p.once.Do(p.afterDelete)
	}
	return err
}

func (p *pausingCredentialDAO) DeleteIfMatch(ctx context.Context, e *credentialEntity) (bool, error) {
	deleted, err := p.GenericDAO.DeleteIfMatch(ctx, e)
	if err == nil {
		p.once.Do(p.afterDelete)
	}
	return deleted, err
}

// Two cleanups read the same committed claim. One deletes it (with the
// account's last credential), an invite retry claims, saves and commits a
// replacement, and only then does the stale cleanup act on what it read. The
// replacement claim and its credential must stay visible.
func TestCredentialStore_StaleClaimCleanupKeepsReplacementClaim(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	live := newTestCredentialStore(t, factory)

	claim, err := live.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	first := &Credential{ID: []byte("first-passkey"), UserID: uniquenessOwner}
	require.NoError(t, claim.Save(ctx, first))
	require.NoError(t, claim.Commit(ctx, first))

	replacement := &Credential{ID: []byte("replacement-passkey"), UserID: uniquenessOwner}
	stale := newTestCredentialStore(t, factory)
	// Cleanup A pauses after it deleted the credentials, before it drops
	// the claim: the window in which a claim read would see the
	// replacement.
	stale.creds = &pausingCredentialDAO{GenericDAO: stale.creds, afterDelete: func() {
		// Cleanup B: the account has no credential left; its claim goes.
		require.NoError(t, live.DeleteByUserID(ctx, uniquenessOwner))
		// The invite retry enrols again.
		retry, err := live.ClaimFirstCredential(ctx, uniquenessOwner)
		require.NoError(t, err)
		require.NoError(t, retry.Save(ctx, replacement))
		require.NoError(t, retry.Commit(ctx, replacement))
	}}
	require.NoError(t, stale.DeleteByUserID(ctx, uniquenessOwner))

	_, err = live.claims.GetByNaturalKey(credentialScope(ctx), encodeID(uniquenessOwner))
	require.NoError(t, err, "the replacement first-credential claim must survive the stale cleanup")
	owned, err := live.GetByUserID(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.Len(t, owned, 1, "the replacement passkey must stay visible")
	assert.Equal(t, replacement.ID, owned[0].ID)
}

// TestFirstCredentialClaim_CommitFencesRecoveryAndReleaseDropsIt is the
// claim side of a PIV activation: it commits its claim before it activates,
// so a recoverer past the lease is refused, and a failed activation then
// releases the committed claim for a later attempt.
func TestFirstCredentialClaim_CommitFencesRecoveryAndReleaseDropsIt(t *testing.T) {
	ctx := context.Background()
	factory := newTestDAOFactory()
	piv := newTestCredentialStore(t, factory)

	claim, err := piv.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err)
	require.NoError(t, claim.Commit(ctx, nil))

	recoverer := newTestCredentialStore(t, factory)
	recoverer.now = pastClaimLease()
	_, err = recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
	require.ErrorIs(t, err, ErrFirstCredentialClaimed, "a committed claim must fence recovery past its lease")

	require.NoError(t, claim.Release(ctx))
	_, err = recoverer.ClaimFirstCredential(ctx, uniquenessOwner)
	require.NoError(t, err, "a released committed claim must let a later activation claim afresh")
}

// TestCredentialStore_TenantBoundSignCountUpdate proves a non-system
// tenant-bound assertion reaches its credential at the counter update.
