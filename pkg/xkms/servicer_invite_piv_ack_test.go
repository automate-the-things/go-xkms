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
	"errors"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// releaseCountStore counts the Release calls on the claims it hands out.
type releaseCountStore struct {
	webauthn.CredentialStore
	releases atomic.Int32
}

func (s *releaseCountStore) ClaimFirstCredential(ctx context.Context, userID []byte) (webauthn.FirstCredentialClaim, error) {
	claim, err := s.CredentialStore.ClaimFirstCredential(ctx, userID)
	if err != nil {
		return claim, err
	}
	return &releaseCountClaim{FirstCredentialClaim: claim, store: s}, nil
}

type releaseCountClaim struct {
	webauthn.FirstCredentialClaim
	store *releaseCountStore
}

func (c *releaseCountClaim) Release(ctx context.Context) error {
	c.store.releases.Add(1)
	return c.FirstCredentialClaim.Release(ctx)
}

// newReleaseCountService installs a WebAuthn service on f whose credential
// store counts claim releases.
func newReleaseCountService(t *testing.T, f *inviteFixture) *releaseCountStore {
	t.Helper()
	store := &releaseCountStore{CredentialStore: f.credentials}
	cfg := &webauthn.Config{
		RPID:          f.rp.ID,
		RPDisplayName: f.rp.Name,
		RPOrigins:     []string{f.rp.Origin},
	}
	waSvc, err := webauthn.NewService(webauthn.ServiceParams{
		Config:          cfg,
		UserStore:       webauthntest.NewStoresFor(t, f.users).Users,
		SessionStore:    webauthn.NewMemorySessionStore(),
		CredentialStore: store,
	})
	require.NoError(t, err)
	f.svc.SetWebAuthn(waSvc)
	return store
}

// An ActivateWithCertBinding error can mean the binding committed and its
// acknowledgement was lost: the activation re-reads the account and, when
// it is active and bound to this certificate, completes the invitation
// without releasing the claim (Codex P1 servicer_invite.go:515).
func TestActivateInvitePIV_LostAcknowledgementCompletes(t *testing.T) {
	f := newInviteFixture(t)
	token := f.mintInvite(t)

	caCert, leafCert, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	f.svc.SetCA(&mockCA{bundlePEM: pemEncodeCert(caCert)})
	store := newReleaseCountService(t, f)

	activate := f.users.activateWithCertBinding
	f.users.activateWithCertBinding = func(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
		if _, err := activate(ctx, userID, thumbprint, notAfterUnix); err != nil {
			return nil, err
		}
		return nil, errors.New("injected: acknowledgement lost")
	}

	result, err := f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	require.NoError(t, err, "a committed binding whose acknowledgement was lost completes the invitation")
	assert.Equal(t, inviteFixtureQRDBUserID, result.UserID)
	assert.Equal(t, string(qrdbsdk.LifecycleActive), f.lifecycle(t, inviteFixtureQRDBUserID))
	assert.Len(t, f.certBindings(inviteFixtureQRDBUserID), 1)
	assert.Zero(t, store.releases.Load(), "the claim of a committed activation is never released")
	_, err = f.getInvite(inviteFixtureTenant, token)
	require.ErrorIs(t, err, ErrInviteUnusable, "the activated invitation is consumed")
}

// When the re-read after an unclear ActivateWithCertBinding error fails
// too, the outcome is unknown: the request fails and the claim stays
// fenced (Codex P1 servicer_invite.go:515).
func TestActivateInvitePIV_UnclearActivationAndFailedReadKeepsClaim(t *testing.T) {
	f := newInviteFixture(t)
	token := f.mintInvite(t)

	caCert, leafCert, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	f.svc.SetCA(&mockCA{bundlePEM: pemEncodeCert(caCert)})
	store := newReleaseCountService(t, f)

	var unclear atomic.Bool
	getUser := f.users.getUser
	f.users.getUser = func(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
		if unclear.Load() {
			return nil, errors.New("injected: read failed")
		}
		return getUser(ctx, id)
	}
	activate := f.users.activateWithCertBinding
	f.users.activateWithCertBinding = func(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
		if _, err := activate(ctx, userID, thumbprint, notAfterUnix); err != nil {
			return nil, err
		}
		unclear.Store(true)
		return nil, errors.New("injected: acknowledgement lost")
	}

	_, err = f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	require.Error(t, err, "an unknown activation outcome fails the request")
	assert.Zero(t, store.releases.Load(), "the claim stays fenced while the outcome is unknown")
}
