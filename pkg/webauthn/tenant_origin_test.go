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
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A tenant's relying party must refuse an assertion whose signed origin is
// a host TenantHosts maps to another tenant, whatever host the API request
// arrived on; an unmapped (shared) origin stays accepted.
func TestFinishLogin_SignedOriginMappedToOtherTenantRefused(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		RPID:                    "example.com",
		RPDisplayName:           "Example Corp",
		RPOrigins:               []string{"https://example.com", "https://acme.example.com", "https://beta.example.com"},
		TenantHosts:             map[string]string{"acme.example.com": "acme", "beta.example.com": "beta"},
		AllowPublicRegistration: openRegistration(),
	}
	users, creds := newTestStores(t)
	svc, err := NewService(ServiceParams{
		TenantID: "beta", Config: cfg, UserStore: users,
		SessionStore: NewMemorySessionStore(), CredentialStore: creds,
	})
	require.NoError(t, err)

	authenticator := virtualwebauthn.NewAuthenticator()
	credential := newEC2Credential(t)
	shared := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: "https://example.com"}

	regOptions, regSessionID, err := svc.BeginRegistration(ctx, "bob@example.com", "Bob")
	require.NoError(t, err)
	regJSON, err := json.Marshal(regOptions.Response)
	require.NoError(t, err)
	parsedReg, err := virtualwebauthn.ParseAttestationOptions(string(regJSON))
	require.NoError(t, err)
	attestation, err := parseAttestationResponse(virtualwebauthn.CreateAttestationResponse(shared, authenticator, credential, *parsedReg))
	require.NoError(t, err)
	_, user, err := svc.FinishRegistration(ctx, regSessionID, attestation)
	require.NoError(t, err)
	authenticator.AddCredential(credential)

	login := func(origin string) error {
		options, sessionID, err := svc.BeginLogin(ctx, user.WebAuthnID())
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsed, err := virtualwebauthn.ParseAssertionOptions(string(optionsJSON))
		require.NoError(t, err)
		rp := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: origin}
		assertion, err := parseAssertionResponse(virtualwebauthn.CreateAssertionResponse(rp, authenticator, credential, *parsed))
		require.NoError(t, err)
		_, _, err = svc.FinishLogin(ctx, sessionID, user.WebAuthnID(), assertion)
		return err
	}

	err = login("https://acme.example.com")
	require.Error(t, err, "an origin mapped to acme must not mint a beta token")
	assert.ErrorIs(t, err, ErrVerificationFailed, "refusal reads as a failed assertion")

	require.NoError(t, login("https://beta.example.com"), "beta's own origin")
	require.NoError(t, login("https://example.com"), "a shared origin")
}

// An invitation enrols the first passkey of a pending account on its
// tenant's relying party. The signed origin must not be a host mapped to
// another tenant, exactly as at login: an attestation made for acme's
// origin does not enrol a beta account.
func TestFinishInviteRegistration_SignedOriginMappedToOtherTenantRefused(t *testing.T) {
	ctx := context.Background()
	cfg := &Config{
		RPID:          "example.com",
		RPDisplayName: "Example Corp",
		RPOrigins:     []string{"https://example.com", "https://acme.example.com", "https://beta.example.com"},
		TenantHosts:   map[string]string{"acme.example.com": "acme", "beta.example.com": "beta"},
	}
	users, creds, accounts := newTestAdapter(t)
	svc, err := NewService(ServiceParams{
		TenantID: "beta", Config: cfg, UserStore: users,
		SessionStore: NewMemorySessionStore(), CredentialStore: creds,
	})
	require.NoError(t, err)
	const email = "invitee@example.com"
	_, err = users.Create(ctx, email, "Invitee")
	require.NoError(t, err)
	accounts.setStanding(t, "system", email, qrdbsdk.LifecyclePending, nil)

	enrol := func(origin string) error {
		options, sessionID, err := svc.BeginInviteRegistration(ctx, email)
		require.NoError(t, err)
		optionsJSON, err := json.Marshal(options.Response)
		require.NoError(t, err)
		parsed, err := virtualwebauthn.ParseAttestationOptions(string(optionsJSON))
		require.NoError(t, err)
		rp := virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: origin}
		attestation, err := parseAttestationResponse(virtualwebauthn.CreateAttestationResponse(
			rp, virtualwebauthn.NewAuthenticator(), newEC2Credential(t), *parsed))
		require.NoError(t, err)
		_, err = svc.FinishInviteRegistration(ctx, sessionID, attestation)
		return err
	}

	err = enrol("https://acme.example.com")
	require.Error(t, err, "an origin mapped to acme must not enrol a beta account")
	assert.ErrorIs(t, err, ErrVerificationFailed, "refusal reads as a failed attestation")

	require.NoError(t, enrol("https://beta.example.com"), "beta's own origin")
}
