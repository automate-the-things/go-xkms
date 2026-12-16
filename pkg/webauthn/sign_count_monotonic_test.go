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
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// updateHookStore runs beforeUpdate once, just before the next Update reaches the store.
type updateHookStore struct {
	CredentialStore
	beforeUpdate func()
}

func (s *updateHookStore) Update(ctx context.Context, cred *Credential) error {
	if h := s.beforeUpdate; h != nil {
		s.beforeUpdate = nil
		h()
	}
	return s.CredentialStore.Update(ctx, cred)
}

func TestFinishLogin_RacingVerifyAssertionNeverLowersSignCount(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		RPID:                    "example.com",
		RPDisplayName:           "Example Corp",
		RPOrigins:               []string{"https://example.com"},
		AllowPublicRegistration: openRegistration(),
	}
	users, inner := newTestStores(t)
	creds := &updateHookStore{CredentialStore: inner}
	svc, err := NewService(ServiceParams{Config: cfg, UserStore: users, SessionStore: NewMemorySessionStore(), CredentialStore: creds})
	require.NoError(t, err)

	rp := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: cfg.RPOrigins[0]}
	authenticator := virtualwebauthn.NewAuthenticator()
	credential := newEC2Credential(t)

	regOptions, regSessionID, err := svc.BeginRegistration(ctx, "race@example.com", "Race User")
	require.NoError(t, err)
	regOptionsJSON, err := json.Marshal(regOptions.Response)
	require.NoError(t, err)
	parsedRegOptions, err := virtualwebauthn.ParseAttestationOptions(string(regOptionsJSON))
	require.NoError(t, err)
	parsedAttestation, err := parseAttestationResponse(virtualwebauthn.CreateAttestationResponse(rp, authenticator, credential, *parsedRegOptions))
	require.NoError(t, err)
	_, user, err := svc.FinishRegistration(ctx, regSessionID, parsedAttestation)
	require.NoError(t, err)
	authenticator.AddCredential(credential)

	beginLogin := func() (string, []byte, *virtualwebauthn.AssertionOptions) {
		options, sessionID, err := svc.BeginLogin(ctx, user.WebAuthnID())
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsed, err := virtualwebauthn.ParseAssertionOptions(string(optionsJSON))
		require.NoError(t, err)
		return sessionID, parsed.Challenge, parsed
	}

	loginSession, _, loginOptions := beginLogin()
	login := credential
	login.Counter = 5
	loginAssertion, err := parseAssertionResponse(virtualwebauthn.CreateAssertionResponse(rp, authenticator, login, *loginOptions))
	require.NoError(t, err)

	// VerifyAssertion advances the counter to 10 between the login's read and its write.
	creds.beforeUpdate = func() {
		_, challenge, options := beginLogin()
		later := credential
		later.Counter = 10
		a, err := parseAssertionResponse(virtualwebauthn.CreateAssertionResponse(rp, authenticator, later, *options))
		require.NoError(t, err)
		stored, err := inner.GetByCredentialID(ctx, a.RawID)
		require.NoError(t, err)
		count, err := svc.VerifyAssertion(ctx, &AssertionVerification{Challenge: challenge, Credential: stored, Assertion: a})
		require.NoError(t, err)
		require.Equal(t, uint32(10), count)
	}

	_, _, _ = svc.FinishLogin(ctx, loginSession, user.WebAuthnID(), loginAssertion)
	require.Nil(t, creds.beforeUpdate, "the login must reach the credential write")

	saved, err := inner.GetByCredentialID(ctx, loginAssertion.RawID)
	require.NoError(t, err)
	assert.Equal(t, uint32(10), saved.Authenticator.SignCount)
}
