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
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// overwritingCredentialStore wraps a CredentialStore so that Save replaces a
// credential with the same ID instead of refusing it.
type overwritingCredentialStore struct {
	CredentialStore
	lookupErr error
	saves     atomic.Int32
	saveMu    sync.Mutex
}

func (s *overwritingCredentialStore) Save(ctx context.Context, cred *Credential) error {
	s.saves.Add(1)
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if _, err := s.CredentialStore.GetByCredentialID(ctx, cred.ID); err == nil {
		if err := s.Delete(ctx, cred.ID); err != nil {
			return err
		}
	}
	return s.CredentialStore.Save(ctx, cred)
}

func (s *overwritingCredentialStore) Create(ctx context.Context, cred *Credential) error {
	s.saves.Add(1)
	return s.CredentialStore.Create(ctx, cred)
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
	assert.Zero(t, store.saves.Load(), "nothing is saved when the lookup fails")

	_, err = f.creds.GetByCredentialID(ctx, credential.ID)
	require.ErrorIs(t, err, ErrCredentialNotFound)
}

// lookupBarrierStore holds each not-found lookup until two lookups arrived or a timeout passed.
type lookupBarrierStore struct {
	*overwritingCredentialStore
	mu      sync.Mutex
	arrived int
	both    chan struct{}
}

func (s *lookupBarrierStore) GetByCredentialID(ctx context.Context, credID []byte) (*Credential, error) {
	cred, err := s.overwritingCredentialStore.GetByCredentialID(ctx, credID)
	if !errors.Is(err, ErrCredentialNotFound) {
		return cred, err
	}
	s.mu.Lock()
	s.arrived++
	if s.arrived == 2 {
		close(s.both)
	}
	s.mu.Unlock()
	select {
	case <-s.both:
	case <-time.After(300 * time.Millisecond):
	}
	return cred, err
}

func TestFinishRegistration_ConcurrentSameIDOnlyOneSucceeds(t *testing.T) {
	f, inner := newOverwritingEnrollFixture(t)
	ctx := context.Background()
	store := &lookupBarrierStore{overwritingCredentialStore: inner, both: make(chan struct{})}
	allow := true
	cfg := validTestConfig()
	cfg.AllowPublicRegistration = &allow
	svc, err := NewService(ServiceParams{
		Config:          cfg,
		UserStore:       f.users,
		SessionStore:    NewMemorySessionStore(),
		CredentialStore: store,
	})
	require.NoError(t, err)

	credential := newEC2Credential(t)
	sessions := make([]string, 2)
	responses := make([]*protocol.ParsedCredentialCreationData, 2)
	for i, name := range []string{"first@example.com", "second@example.com"} {
		options, sessionID, err := svc.BeginRegistration(ctx, name, name)
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsedOptions, err := virtualwebauthn.ParseAttestationOptions(string(optionsJSON))
		require.NoError(t, err)
		attestation := virtualwebauthn.CreateAttestationResponse(f.rp, virtualwebauthn.NewAuthenticator(), credential, *parsedOptions)
		parsed, err := parseAttestationResponse(attestation)
		require.NoError(t, err)
		sessions[i], responses[i] = sessionID, parsed
	}

	users := make([]User, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range sessions {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, users[i], errs[i] = svc.FinishRegistration(ctx, sessions[i], responses[i])
		}(i)
	}
	wg.Wait()

	var winner User
	refused := 0
	for i, err := range errs {
		if err == nil {
			winner = users[i]
			continue
		}
		require.ErrorIs(t, err, ErrCredentialAlreadyExists)
		refused++
	}
	require.Equal(t, 1, refused, "exactly one registration of the shared ID is refused")
	require.NotNil(t, winner)
	stored, err := f.creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)
	assert.Equal(t, winner.WebAuthnID(), stored.UserID)
}

func TestFinishRegistration_TwoServicesSharingStoreOnlyOneSucceeds(t *testing.T) {
	f, inner := newOverwritingEnrollFixture(t)
	ctx := context.Background()
	store := &lookupBarrierStore{overwritingCredentialStore: inner, both: make(chan struct{})}
	allow := true
	services := make([]*Service, 2)
	for i := range services {
		cfg := validTestConfig()
		cfg.AllowPublicRegistration = &allow
		svc, err := NewService(ServiceParams{
			Config:          cfg,
			UserStore:       f.users,
			SessionStore:    NewMemorySessionStore(),
			CredentialStore: store,
		})
		require.NoError(t, err)
		services[i] = svc
	}

	credential := newEC2Credential(t)
	sessions := make([]string, 2)
	responses := make([]*protocol.ParsedCredentialCreationData, 2)
	for i, name := range []string{"first@example.com", "second@example.com"} {
		options, sessionID, err := services[i].BeginRegistration(ctx, name, name)
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsedOptions, err := virtualwebauthn.ParseAttestationOptions(string(optionsJSON))
		require.NoError(t, err)
		attestation := virtualwebauthn.CreateAttestationResponse(f.rp, virtualwebauthn.NewAuthenticator(), credential, *parsedOptions)
		parsed, err := parseAttestationResponse(attestation)
		require.NoError(t, err)
		sessions[i], responses[i] = sessionID, parsed
	}

	users := make([]User, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i := range services {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, users[i], errs[i] = services[i].FinishRegistration(ctx, sessions[i], responses[i])
		}(i)
	}
	wg.Wait()

	var winner User
	refused := 0
	for i, err := range errs {
		if err == nil {
			winner = users[i]
			continue
		}
		require.ErrorIs(t, err, ErrCredentialAlreadyExists)
		refused++
	}
	require.Equal(t, 1, refused, "exactly one registration across the two services is refused")
	require.NotNil(t, winner)
	stored, err := f.creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)
	assert.Equal(t, winner.WebAuthnID(), stored.UserID)
}
