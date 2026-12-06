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

package token

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// rbacServiceBind models Node.ServiceContext on an RBAC-enforcing node: it
// swaps the identity for the system service principal but keeps an explicit
// tenant binding, so a call bound to any tenant other than the system one
// is refused ("identity not in target tenant").
func rbacServiceBind(ctx context.Context) (context.Context, error) {
	if tid, ok := qrdbsdk.TenantFromContext(ctx); ok && tid != qrdbsdk.SystemTenantID {
		return nil, errors.New("identity not in target tenant")
	}
	return ctx, nil
}

// TestQRDBRefreshStore_RevokeBySubjectFromNonSystemRequest: the public
// login paths save refresh sessions in system storage, and a DisableUser on
// a non-system request (its context bound to the user's tenant) must still
// revoke them, so re-enabling the account cannot revive the old refresh
// token.
func TestQRDBRefreshStore_RevokeBySubjectFromNonSystemRequest(t *testing.T) {
	store, err := NewQRDBRefreshStore(newGuardedMemoryKV(), WithCallContext(rbacServiceBind))
	require.NoError(t, err)
	issuer := newIssuerWithStore(t, store)

	// Public login: no tenant binding on the request.
	pair, err := issuer.Mint(context.Background(), testIdentity())
	require.NoError(t, err)

	// DisableUser on a non-system request.
	tenantCtx := qrdbsdk.ContextWithTenant(context.Background(), "acme")
	require.NoError(t, issuer.RevokeBySubject(tenantCtx, testIdentity().TenantID, testIdentity().Subject))

	// After re-enable, the old refresh token stays refused.
	_, err = issuer.Refresh(context.Background(), pair.RefreshToken)
	var revokedErr *RefreshRevokedError
	require.ErrorAs(t, err, &revokedErr)
}

// TestQRDBRefreshStore_RevokeBySubjectIsTenantScoped is PR #2296's Codex
// round-5 P1: every tenant's refresh bookkeeping shares the system store and
// usernames are tenant-scoped, so disabling alice in tenant A must leave
// alice in tenant B and alice in the system tenant signed in.
func TestQRDBRefreshStore_RevokeBySubjectIsTenantScoped(t *testing.T) {
	store, err := NewQRDBRefreshStore(newGuardedMemoryKV(), WithCallContext(rbacServiceBind))
	require.NoError(t, err)
	issuer := newIssuerWithStore(t, store)

	alice := func(tenantID string) *auth.Identity {
		return &auth.Identity{Subject: "alice", TenantID: tenantID, Metadata: map[string]string{"username": "alice"}}
	}
	pairA, err := issuer.Mint(context.Background(), alice("tenant-a"))
	require.NoError(t, err)
	pairB, err := issuer.Mint(context.Background(), alice("tenant-b"))
	require.NoError(t, err)
	pairSys, err := issuer.Mint(context.Background(), alice(qrdbsdk.SystemTenantID))
	require.NoError(t, err)

	tenantCtx := qrdbsdk.ContextWithTenant(context.Background(), "tenant-a")
	require.NoError(t, issuer.RevokeBySubject(tenantCtx, "tenant-a", "alice"))

	_, err = issuer.Refresh(context.Background(), pairA.RefreshToken)
	var revokedErr *RefreshRevokedError
	require.ErrorAs(t, err, &revokedErr, "tenant A alice is revoked")

	_, err = issuer.Refresh(context.Background(), pairB.RefreshToken)
	require.NoError(t, err, "tenant B alice stays signed in")
	_, err = issuer.Refresh(context.Background(), pairSys.RefreshToken)
	require.NoError(t, err, "system-tenant alice stays signed in")
}

// TestIssuerMint_EmptyTenantPersistsSystemTenant covers a system identity
// minted with an empty tenant: the new record must carry the canonical
// system tenant, so revoking a same-named user in another tenant leaves the
// session signed in (an empty stored tenant is the legacy any-tenant case).
func TestIssuerMint_EmptyTenantPersistsSystemTenant(t *testing.T) {
	store, err := NewQRDBRefreshStore(newGuardedMemoryKV(), WithCallContext(rbacServiceBind))
	require.NoError(t, err)
	issuer := newIssuerWithStore(t, store)

	pair, err := issuer.Mint(context.Background(), &auth.Identity{Subject: "alice", Metadata: map[string]string{"username": "alice"}})
	require.NoError(t, err)

	tenantCtx := qrdbsdk.ContextWithTenant(context.Background(), "tenant-a")
	require.NoError(t, issuer.RevokeBySubject(tenantCtx, "tenant-a", "alice"))

	_, err = issuer.Refresh(context.Background(), pair.RefreshToken)
	require.NoError(t, err, "a system session minted with an empty tenant survives another tenant's revocation")
}

// TestRecordOwnedBy_TenantlessRecordFailsClosed: a record saved before Record
// carried a tenant is owned by its subject in any tenant, so a revocation in
// the subject's tenant never skips it. Records that carry a tenant stay
// tenant-scoped.
func TestRecordOwnedBy_TenantlessRecordFailsClosed(t *testing.T) {
	legacy := &Record{Subject: "alice"}
	require.True(t, legacy.ownedBy(qrdbsdk.SystemTenantID, "alice"))
	require.True(t, legacy.ownedBy("", "alice"))
	require.True(t, legacy.ownedBy("tenant-a", "alice"))
	require.False(t, legacy.ownedBy(qrdbsdk.SystemTenantID, "bob"))
	require.False(t, legacy.ownedBy("tenant-a", "bob"))

	scoped := &Record{Subject: "alice", TenantID: "tenant-a"}
	require.True(t, scoped.ownedBy("tenant-a", "alice"))
	require.False(t, scoped.ownedBy("tenant-b", "alice"))
	require.False(t, scoped.ownedBy("", "alice"))
}

// TestRefreshStore_PreUpgradeRecordRevokedInUserTenant is PR #2296's Codex
// round-1 P1 at a8849cf02: a refresh record saved before Record carried a
// tenant must be revoked when its non-system user is disabled or deleted, so
// re-enabling the account cannot revive the old refresh token.
func TestRefreshStore_PreUpgradeRecordRevokedInUserTenant(t *testing.T) {
	stores := map[string]func(t *testing.T) RefreshStore{
		"memory": func(*testing.T) RefreshStore { return NewMemoryRefreshStore() },
		"qrdb": func(t *testing.T) RefreshStore {
			store, err := NewQRDBRefreshStore(newGuardedMemoryKV(), WithCallContext(rbacServiceBind))
			require.NoError(t, err)
			return store
		},
	}
	for name, newStore := range stores {
		t.Run(name, func(t *testing.T) {
			store := newStore(t)
			issuer := newIssuerWithStore(t, store)

			// A pre-upgrade session: the record carries no tenant. New
			// records always carry one, so the legacy record is written
			// back over the minted one.
			legacy := &auth.Identity{Subject: "alice", Metadata: map[string]string{"username": "alice"}}
			pair, err := issuer.Mint(context.Background(), legacy)
			require.NoError(t, err)
			claims := jwt.MapClaims{}
			_, _, err = jwt.NewParser().ParseUnverified(pair.RefreshToken, claims)
			require.NoError(t, err)
			require.NoError(t, store.Save(context.Background(), &Record{
				JTI: claims["jti"].(string), Family: claims["fam"].(string), Subject: "alice",
				ExpiresAt: time.Now().Add(time.Hour).Unix(),
			}))

			// alice is a tenant-a user; DisableUser runs on her tenant's request.
			tenantCtx := qrdbsdk.ContextWithTenant(context.Background(), "tenant-a")
			require.NoError(t, issuer.RevokeBySubject(tenantCtx, "tenant-a", "alice"))

			// After re-enable, the old refresh token stays refused.
			_, err = issuer.Refresh(context.Background(), pair.RefreshToken)
			var revokedErr *RefreshRevokedError
			require.ErrorAs(t, err, &revokedErr)
		})
	}
}
