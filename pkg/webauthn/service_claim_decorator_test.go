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

package webauthn

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// losingClaim is a first-credential claim whose Commit loses: as the real
// claim does when another ceremony recovered it, it removes the saved
// credential from the underlying store, past any decorator.
type losingClaim struct {
	FirstCredentialClaim
	underlying CredentialStore
}

func (c losingClaim) Commit(ctx context.Context, cred *Credential) error {
	if cred != nil {
		_ = c.underlying.Delete(ctx, cred.ID)
	}
	_ = c.FirstCredentialClaim.Release(ctx)
	return ErrFirstCredentialClaimed
}

// publishingCredStore is a decorator that records the Saves and Deletes it
// sees, as one publishing a login factor per credential would.
type publishingCredStore struct {
	CredentialStore
	saved, deleted [][]byte
}

func (p *publishingCredStore) Save(ctx context.Context, cred *Credential) error {
	if err := p.CredentialStore.Save(ctx, cred); err != nil {
		return err
	}
	p.saved = append(p.saved, cred.ID)
	return nil
}

func (p *publishingCredStore) Delete(ctx context.Context, credID []byte) error {
	p.deleted = append(p.deleted, credID)
	return p.CredentialStore.Delete(ctx, credID)
}

func (p *publishingCredStore) ClaimFirstCredential(ctx context.Context, userID []byte) (FirstCredentialClaim, error) {
	claim, err := p.CredentialStore.ClaimFirstCredential(ctx, userID)
	if err != nil {
		return nil, err
	}
	return losingClaim{FirstCredentialClaim: claim, underlying: p.CredentialStore}, nil
}

// A finish whose first-credential claim loses removes its credential
// through the decorated store too, so a decorator that published a login
// factor on Save withdraws it.
func TestFinishInviteRegistration_LosingClaimDeletesThroughDecorator(t *testing.T) {
	ctx := context.Background()
	f := newEnrollFixture(t, false)
	decorated := &publishingCredStore{CredentialStore: f.creds}
	svc, err := NewService(ServiceParams{
		Config:          validTestConfig(),
		UserStore:       f.users,
		SessionStore:    NewMemorySessionStore(),
		CredentialStore: decorated,
	})
	require.NoError(t, err)

	u := f.mustCreatePending(t, "loser@example.com")
	options, sessionID, err := svc.BeginInviteRegistration(ctx, u.WebAuthnID())
	require.NoError(t, err)
	parsed, err := parseAttestationResponse(f.inviteAttestation(t, options, newEC2Credential(t)))
	require.NoError(t, err)
	_, err = svc.FinishInviteRegistration(ctx, sessionID, u.WebAuthnID(), parsed)
	require.ErrorIs(t, err, ErrRegistrationRefused)

	require.Len(t, decorated.saved, 1, "the decorator saw the credential's Save")
	deletedSaved := false
	for _, id := range decorated.deleted {
		if bytes.Equal(id, decorated.saved[0]) {
			deletedSaved = true
		}
	}
	assert.True(t, deletedSaved, "the losing finish must delete its credential through the decorator")
	creds, err := f.creds.GetByUserID(ctx, u.WebAuthnID())
	require.NoError(t, err)
	assert.Empty(t, creds)
}
