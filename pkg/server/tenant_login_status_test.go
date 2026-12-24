// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"testing"

	"github.com/descope/virtualwebauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// TestTenantLogin_EmbeddedNodeSuspendedTenantRefusesLoginAndRefresh suspends
// tenant-b the way an administrator does (UpdateTenantStatus, which writes
// go-qrdb's operational status and leaves the local CA record alone): from
// then on the tenant's passkey login and token refresh are refused, and
// reactivating it admits the login again.
func TestTenantLogin_EmbeddedNodeSuspendedTenantRefusesLoginAndRefresh(t *testing.T) {
	node := newTenantLoginNode(t)
	server, svc := node.server, node.svc
	ctx := context.Background()

	rp := virtualwebauthn.RelyingParty{Name: "Test", ID: "localhost", Origin: "https://localhost"}
	authn := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	begin, err := svc.BeginInviteRegistration(ctx, &transport.BeginInviteRegistrationRequest{
		TenantID: "tenant-b",
		Token:    node.inviteToken,
	})
	require.NoError(t, err)
	attOpts, err := virtualwebauthn.ParseAttestationOptions(publicKeyOptions(t, begin.OptionsJSON))
	require.NoError(t, err)
	finished, err := svc.FinishInviteRegistration(ctx, &transport.FinishInviteRegistrationRequest{
		TenantID:        "tenant-b",
		Token:           node.inviteToken,
		SessionID:       begin.SessionID,
		AttestationJSON: virtualwebauthn.CreateAttestationResponse(rp, authn, cred, *attOpts),
	})
	require.NoError(t, err)
	authn.AddCredential(cred)
	authn.Options.UserHandle = []byte(attOpts.UserID)

	login := func() error {
		t.Helper()
		b, err := svc.BeginAuthentication(ctx, &transport.BeginAuthenticationRequest{Email: tenantLoginEmail, TenantID: "tenant-b"})
		require.NoError(t, err, "begin answers with options, never an error")
		asOpts, err := virtualwebauthn.ParseAssertionOptions(publicKeyOptions(t, b.OptionsJSON))
		require.NoError(t, err)
		resp, err := svc.FinishAuthentication(ctx, &transport.FinishAuthenticationRequest{
			SessionID:     b.SessionID,
			Email:         tenantLoginEmail,
			AssertionJSON: virtualwebauthn.CreateAssertionResponse(rp, authn, cred, *asOpts),
			TenantID:      "tenant-b",
		})
		if err == nil && (resp == nil || !resp.Success) {
			return errLoginRefused
		}
		return err
	}
	require.NoError(t, login(), "an active tenant's login succeeds")

	issuer := server.tokenIssuer
	require.NotNil(t, issuer)
	pair, err := issuer.Mint(ctx, &auth.Identity{
		Subject:  base64.RawURLEncoding.EncodeToString(webauthn.HandleFromUserID(finished.UserID)),
		TenantID: "tenant-b",
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUserHandle},
	})
	require.NoError(t, err)

	tenants, err := admin.NewTenantAwareAdminService(nil, nil, nil, slog.Default(), "test", nil)
	require.NoError(t, err)
	tenants.SetTenantService(svc.TenantService())
	sysAdmin := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "e2e-operator",
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	}), qrdbsdk.SystemTenantID)
	require.NoError(t, tenants.UpdateTenantStatus(sysAdmin, "tenant-b", string(qrdbsdk.TenantStatusSuspended)))

	require.Error(t, login(), "a suspended tenant's passkey login must be refused")
	_, err = issuer.Refresh(ctx, pair.RefreshToken)
	require.Error(t, err, "a suspended tenant's session must not refresh")

	require.NoError(t, tenants.UpdateTenantStatus(sysAdmin, "tenant-b", string(qrdbsdk.TenantStatusActive)))
	require.NoError(t, login(), "a reactivated tenant's login succeeds again")
}

// errLoginRefused marks a finish that answered without success.
var errLoginRefused = errors.New("login refused")
