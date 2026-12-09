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
	"sync/atomic"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// saveOnlyDecorator embeds a CredentialStore and overrides Save only, the
// shape of a decorator that does extra work (such as enrolling an auth
// factor) on every accepted registration.
type saveOnlyDecorator struct {
	CredentialStore
	saves atomic.Int32
}

func (d *saveOnlyDecorator) Save(ctx context.Context, cred *Credential) error {
	if err := d.CredentialStore.Save(ctx, cred); err != nil {
		return err
	}
	d.saves.Add(1)
	return nil
}

func TestFinishRegistration_SaveOnlyDecoratorSeesEveryRegistration(t *testing.T) {
	allow := true
	cfg := validTestConfig()
	cfg.AllowPublicRegistration = &allow
	users, creds, _ := newTestAdapter(t)
	decorator := &saveOnlyDecorator{CredentialStore: creds}
	svc, err := NewService(ServiceParams{
		Config:          cfg,
		UserStore:       users,
		SessionStore:    NewMemorySessionStore(),
		CredentialStore: decorator,
	})
	require.NoError(t, err)
	rp := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: cfg.RPOrigins[0]}
	ctx := context.Background()
	credential := newEC2Credential(t)

	register := func(name string) (User, error) {
		options, sessionID, err := svc.BeginRegistration(ctx, name, name)
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsedOptions, err := virtualwebauthn.ParseAttestationOptions(string(optionsJSON))
		require.NoError(t, err)
		attestation := virtualwebauthn.CreateAttestationResponse(rp, virtualwebauthn.NewAuthenticator(), credential, *parsedOptions)
		parsed, err := parseAttestationResponse(attestation)
		require.NoError(t, err)
		_, user, err := svc.FinishRegistration(ctx, sessionID, parsed)
		return user, err
	}

	first, err := register("first@example.com")
	require.NoError(t, err)
	assert.Equal(t, int32(1), decorator.saves.Load(), "an accepted registration passes through the decorator's Save")

	_, err = register("second@example.com")
	require.ErrorIs(t, err, ErrCredentialAlreadyExists)
	assert.Equal(t, int32(1), decorator.saves.Load(), "a refused registration is not saved")

	stored, err := creds.GetByCredentialID(ctx, credential.ID)
	require.NoError(t, err)
	assert.Equal(t, first.WebAuthnID(), stored.UserID)
}
