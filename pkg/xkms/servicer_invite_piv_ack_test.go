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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// A PIV activation whose binding committed but whose answer was lost
// leaves the invitation live; a retry with the same certificate redeems it,
// and a retry with any other certificate is still refused.
func TestActivateInvitePIV_RetryAfterLostAnswerRedeems(t *testing.T) {
	f := newInviteFixture(t)
	token := f.mintInvite(t)

	caCert, leafCert, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	otherCA, otherLeaf, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	bundle := append(pemEncodeCert(caCert), pemEncodeCert(otherCA)...)
	f.svc.SetCA(&mockCA{bundlePEM: bundle})

	activate := f.users.activateWithCertBinding
	lost := false
	f.users.activateWithCertBinding = func(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
		u, err := activate(ctx, userID, thumbprint, notAfterUnix)
		if err == nil && !lost {
			lost = true
			return nil, errors.New("injected: activation committed, answer lost")
		}
		return u, err
	}

	_, err = f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	require.Error(t, err, "the lost answer must surface")
	assert.Equal(t, string(qrdbsdk.LifecycleActive), f.lifecycle(t, inviteFixtureQRDBUserID))
	_, err = f.getInvite(inviteFixtureTenant, token)
	require.NoError(t, err, "the invitation stays live after a lost answer")

	_, err = f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(otherLeaf))
	require.ErrorIs(t, err, ErrInviteUnusable, "another certificate must not redeem the invitation")
	_, err = f.getInvite(inviteFixtureTenant, token)
	require.NoError(t, err, "a refused certificate leaves the invitation live")

	result, err := f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	require.NoError(t, err, "a retry with the bound certificate must succeed")
	assert.Equal(t, inviteFixtureQRDBUserID, result.UserID)
	assert.Len(t, f.certBindings(inviteFixtureQRDBUserID), 1, "the retry binds nothing new")
	_, err = f.getInvite(inviteFixtureTenant, token)
	require.ErrorIs(t, err, ErrInviteUnusable, "the retry must redeem the invitation")
}

// A user client that refuses the certificate activation before it writes
// anything releases the first-credential claim, so passkey enrolment of the
// account is not blocked.
func TestActivateInvitePIV_UnsupportedActivatorReleasesClaim(t *testing.T) {
	f := newInviteFixture(t)
	token := f.mintInvite(t)

	caCert, leafCert, err := generateInvitePIVChain(t)
	require.NoError(t, err)
	f.svc.SetCA(&mockCA{bundlePEM: pemEncodeCert(caCert)})

	f.users.activateWithCertBinding = func(context.Context, uint64, string, int64) (*qrdbtransport.User, error) {
		return nil, auth.ErrNodeUsersNoCertActivator
	}

	_, err = f.activatePIV(inviteFixtureTenant, token, pemEncodeCert(leafCert))
	require.Error(t, err)
	var opErr *ErrUserOperation
	require.ErrorAs(t, err, &opErr)
	require.ErrorIs(t, err, auth.ErrNodeUsersNoCertActivator)
	assert.Empty(t, f.certBindings(inviteFixtureQRDBUserID))
	f.requirePendingUnredeemed(t, token, inviteFixtureQRDBUserID)

	claim, err := f.credentials.ClaimFirstCredential(context.Background(), webauthn.HandleFromUserID(inviteFixtureQRDBUserID))
	require.NoError(t, err, "a definite pre-write refusal must release the first-credential claim")
	require.NoError(t, claim.Release(context.Background()))
}
