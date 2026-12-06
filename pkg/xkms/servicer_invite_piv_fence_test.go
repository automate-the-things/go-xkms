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

package xkms

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// firstClaimHookStore wraps the first claim it hands out so afterCommit
// runs once that claim's Commit returns; later claims pass through.
type firstClaimHookStore struct {
	webauthn.CredentialStore
	afterCommit func()
	claim       *raceClaim
}

func (s *firstClaimHookStore) ClaimFirstCredential(ctx context.Context, userID []byte) (webauthn.FirstCredentialClaim, error) {
	claim, err := s.CredentialStore.ClaimFirstCredential(ctx, userID)
	if err != nil || s.claim != nil {
		return claim, err
	}
	s.claim = &raceClaim{FirstCredentialClaim: claim, afterCommit: s.afterCommit}
	return s.claim, nil
}

// passkeyLogin runs a real user-identified passkey login for the fixture's
// invited account with cred, returning the ceremony's error.
func passkeyLogin(t *testing.T, f *inviteFixture, wa *webauthn.Service, cred virtualwebauthn.Credential) error {
	t.Helper()
	ctx := context.Background()
	options, sessionID, err := wa.BeginLoginForHandle(ctx, webauthn.HandleFromUserID(inviteFixtureQRDBUserID))
	if err != nil {
		return err
	}
	responseJSON, err := json.Marshal(options.Response)
	require.NoError(t, err)
	parsedOptions, err := virtualwebauthn.ParseAssertionOptions(string(responseJSON))
	if err != nil {
		return err
	}
	authenticator := virtualwebauthn.NewAuthenticator()
	authenticator.AddCredential(cred)
	assertion := virtualwebauthn.CreateAssertionResponse(f.rp, authenticator, cred, *parsedOptions)
	response, err := protocol.ParseCredentialRequestResponseBody(strings.NewReader(assertion))
	if err != nil {
		return err
	}
	_, _, err = wa.FinishLogin(ctx, sessionID, nil, response)
	return err
}

// TestActivateInvitePIV_PausedAfterActivationRecoveredPasskeyCannotLogIn:
// a PIV activation outlives its claim's lease after Commit(nil); a WebAuthn
// invite finish recovers the claim, commits its passkey and pauses before
// activating. The moment the PIV activation makes the account active, that
// passkey must already be fenced: a real login with it is refused (Codex
// round-5 P1).
func TestActivateInvitePIV_PausedAfterActivationRecoveredPasskeyCannotLogIn(t *testing.T) {
	f := newInviteFixture(t)
	token := f.mintInvite(t)

	caCert, leafCert, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	f.svc.SetCA(&mockCA{bundlePEM: pemEncodeCert(caCert)})

	passkey := newInviteEC2Credential(t)
	finishDone := make(chan error, 1)
	finishAtActivation := make(chan struct{})
	resumeFinish := make(chan struct{})

	// The WebAuthn finish pauses at its activation, after its passkey committed.
	activatePending := f.users.activatePendingUser
	f.users.activatePendingUser = func(ctx context.Context, userID uint64) (*qrdbtransport.User, error) {
		close(finishAtActivation)
		<-resumeFinish
		return activatePending(ctx, userID)
	}

	// One adapter: its users read their credentials from the store the service writes.
	stores := webauthntest.NewStoresFor(t, f.users)
	store := &firstClaimHookStore{CredentialStore: stores.Credentials}
	store.afterCommit = func() {
		// The PIV claim's lease ran out: a WebAuthn finish recovers it.
		require.NoError(t, store.claim.Release(context.Background()))
		begin, err := f.beginRegistration(inviteFixtureTenant, token)
		require.NoError(t, err)
		attestation := f.attestInvite(t, begin.OptionsJSON, passkey)
		go func() {
			_, err := f.finishRegistration(inviteFixtureTenant, token, begin.SessionID, attestation)
			finishDone <- err
		}()
		select {
		case <-finishAtActivation:
		case err := <-finishDone:
			t.Fatalf("the WebAuthn finish ended before its activation: %v", err)
		}
	}
	cfg := &webauthn.Config{
		RPID:          f.rp.ID,
		RPDisplayName: f.rp.Name,
		RPOrigins:     []string{f.rp.Origin},
	}
	waSvc, err := webauthn.NewService(webauthn.ServiceParams{
		Config:          cfg,
		UserStore:       stores.Users,
		SessionStore:    webauthn.NewMemorySessionStore(),
		CredentialStore: store,
	})
	require.NoError(t, err)
	f.svc.SetWebAuthn(waSvc)

	// The PIV activation pauses right after the account went active, and
	// the competing passkey attempts a real login there.
	var loginErr error
	loginTried := false
	activateWithCert := f.users.activateWithCertBinding
	f.users.activateWithCertBinding = func(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
		u, err := activateWithCert(ctx, userID, thumbprint, notAfterUnix)
		if err == nil {
			loginTried = true
			loginErr = passkeyLogin(t, f, waSvc, passkey)
		}
		return u, err
	}

	_, pivErr := f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	close(resumeFinish)
	finishErr := <-finishDone

	require.NoError(t, pivErr, "the PIV activation redeemed the invitation first and wins")
	require.True(t, loginTried, "the PIV activation reached its activation")
	assert.Error(t, loginErr, "the competing passkey logs in while the PIV activation is paused after activating")
	assert.Error(t, finishErr, "the WebAuthn finish lost the account")
	assert.Len(t, f.certBindings(inviteFixtureQRDBUserID), 1, "the PIV winner keeps its binding")
	creds, err := stores.Credentials.GetByUserID(context.Background(), webauthn.HandleFromUserID(inviteFixtureQRDBUserID))
	require.NoError(t, err)
	assert.Empty(t, creds, "the WebAuthn loser leaves no usable passkey")
	assert.Error(t, passkeyLogin(t, f, waSvc, passkey), "the competing passkey never logs in")
}
