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
	"context"
	"errors"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// overwritingCredentialStore wraps a CredentialStore so that Save replaces a
// credential with the same ID instead of refusing it.
type overwritingCredentialStore struct {
	CredentialStore
	lookupErr error
	saves     int
}

func (s *overwritingCredentialStore) Save(ctx context.Context, cred *Credential) error {
	s.saves++
	if _, err := s.CredentialStore.GetByCredentialID(ctx, cred.ID); err == nil {
		if err := s.CredentialStore.Delete(ctx, cred.ID); err != nil {
			return err
		}
	}
	return s.CredentialStore.Save(ctx, cred)
}

func (s *overwritingCredentialStore) GetByCredentialID(ctx context.Context, credID []byte) (*Credential, error) {
	if s.lookupErr != nil {
		return nil, s.lookupErr
	}
	return s.CredentialStore.GetByCredentialID(ctx, credID)
}

// newOverwritingEnrollFixture is newEnrollFixture with the service built over
// an overwritingCredentialStore.
func newOverwritingEnrollFixture(t *testing.T) (*enrollFixture, *overwritingCredentialStore) {
	t.Helper()
	allow := true
	cfg := validTestConfig()
	cfg.AllowPublicRegistration = &allow
	users, creds, accounts := newTestAdapter(t)
	store := &overwritingCredentialStore{CredentialStore: creds}
	svc, err := NewService(ServiceParams{
		Config:          cfg,
		UserStore:       users,
		SessionStore:    NewMemorySessionStore(),
		CredentialStore: store,
	})
	require.NoError(t, err)
	return &enrollFixture{
		svc:      svc,
		users:    users,
		creds:    creds,
		accounts: accounts,
		rp:       virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: cfg.RPOrigins[0]},
	}, store
}

func TestFinishRegistration_ServiceRefusesIDOwnedByAnotherAccount(t *testing.T) {
	f, _ := newOverwritingEnrollFixture(t)
	ctx := context.Background()
	owner, credential := f.enroll(t, "owner@example.com")
	before, err := f.creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)

	options, sessionID, err := f.svc.BeginRegistration(ctx, "second@example.com", "Second")
	require.NoError(t, err)
	_, err = f.attest(t, options, sessionID, credential)
	require.ErrorIs(t, err, ErrCredentialAlreadyExists)

	stored, err := f.creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)
	assert.Equal(t, owner.WebAuthnID(), stored.UserID)
	assert.Equal(t, before.PublicKey, stored.PublicKey)
}

func TestFinishRegistration_ServiceRefusesOwnExistingID(t *testing.T) {
	f, _ := newOverwritingEnrollFixture(t)
	ctx := context.Background()
	owner, credential := f.enroll(t, "owner@example.com")

	options, sessionID, err := f.svc.BeginAddCredential(ctx, sessionFor(owner))
	require.NoError(t, err)
	_, err = f.attest(t, options, sessionID, credential)
	require.ErrorIs(t, err, ErrCredentialAlreadyExists)

	creds, err := f.creds.GetByUserID(ctx, owner.WebAuthnID())
	require.NoError(t, err)
	assert.Len(t, creds, 1)
}

func TestFinishRegistration_CredentialLookupErrorFailsClosed(t *testing.T) {
	f, store := newOverwritingEnrollFixture(t)
	ctx := context.Background()
	lookupErr := errors.New("credential store unavailable")
	store.lookupErr = lookupErr

	options, sessionID, err := f.svc.BeginRegistration(ctx, "new@example.com", "New")
	require.NoError(t, err)
	credential := newEC2Credential(t)
	_, err = f.attest(t, options, sessionID, credential)
	require.ErrorIs(t, err, lookupErr)
	assert.Zero(t, store.saves, "nothing is saved when the lookup fails")

	_, err = f.creds.GetByCredentialID(ctx, credential.ID)
	require.ErrorIs(t, err, ErrCredentialNotFound)
}
