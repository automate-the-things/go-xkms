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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// rewritingStore wraps a RefreshStore and rewrites every record before it is
// saved, so a test can stand in a legacy (tenantless) record or a record whose
// owner no longer matches the token minted with it.
type rewritingStore struct {
	RefreshStore
	rewrite func(*Record)
}

func (s *rewritingStore) Save(ctx context.Context, rec *Record) error {
	cp := *rec
	s.rewrite(&cp)
	return s.RefreshStore.Save(ctx, &cp)
}

// refreshClaimsOf returns the family and jti of a minted refresh token.
func refreshClaimsOf(t *testing.T, refreshToken string) (family, jti string) {
	t.Helper()
	claims := unverifiedClaims(t, refreshToken)
	family, _ = claims["fam"].(string)
	jti, _ = claims["jti"].(string)
	require.NotEmpty(t, family)
	require.NotEmpty(t, jti)
	return family, jti
}

func TestMint_RecordCarriesTenant(t *testing.T) {
	for _, tc := range refreshStoreCases() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := tc.newStore(t)
			issuer := newIssuerWithStore(t, store)

			pair, err := issuer.Mint(ctx, testIdentity())
			require.NoError(t, err)

			family, jti := refreshClaimsOf(t, pair.RefreshToken)
			rec, err := store.Get(ctx, family, jti)
			require.NoError(t, err)
			require.NotNil(t, rec)
			assert.Equal(t, testIdentity().TenantID, rec.TenantID)
		})
	}
}

func TestRevokeBySubject_ScopesToTenantAndLegacyRecords(t *testing.T) {
	for _, tc := range refreshStoreCases() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := tc.newStore(t)
			exp := time.Now().Add(time.Hour).Unix()

			// The same subject name in two tenants is two accounts; a
			// tenantless record predates tenant stamping and is revoked by
			// either tenant's sweep.
			require.NoError(t, store.Save(ctx, &Record{JTI: "j-a", Family: "fam-a", Subject: "alice", TenantID: "tenant-a", ExpiresAt: exp}))
			require.NoError(t, store.Save(ctx, &Record{JTI: "j-b", Family: "fam-b", Subject: "alice", TenantID: "tenant-b", ExpiresAt: exp}))
			require.NoError(t, store.Save(ctx, &Record{JTI: "j-l", Family: "fam-legacy", Subject: "alice", ExpiresAt: exp}))

			require.NoError(t, store.RevokeBySubject(ctx, "tenant-a", "alice"))

			got, err := store.Get(ctx, "fam-a", "j-a")
			require.NoError(t, err)
			assert.Nil(t, got, "tenant-a's family must be revoked")

			got, err = store.Get(ctx, "fam-legacy", "j-l")
			require.NoError(t, err)
			assert.Nil(t, got, "a tenantless legacy family must be revoked")

			got, err = store.Get(ctx, "fam-b", "j-b")
			require.NoError(t, err)
			require.NotNil(t, got, "tenant-b's alice is another account and must survive")
			assert.Equal(t, "tenant-b", got.TenantID)
		})
	}
}

func TestRefresh_TenantlessRecordOfTenantUserRevokesFamily(t *testing.T) {
	for _, tc := range refreshStoreCases() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			inner := tc.newStore(t)
			legacy := &rewritingStore{RefreshStore: inner, rewrite: func(r *Record) { r.TenantID = "" }}
			issuer := newIssuerWithStore(t, legacy)

			pair, err := issuer.Mint(ctx, testIdentity())
			require.NoError(t, err)

			_, err = issuer.Refresh(ctx, pair.RefreshToken)
			var revoked *RefreshRevokedError
			require.ErrorAs(t, err, &revoked)

			family, jti := refreshClaimsOf(t, pair.RefreshToken)
			rec, err := inner.Get(ctx, family, jti)
			require.NoError(t, err)
			assert.Nil(t, rec, "the tenantless family must be revoked")

			err = inner.Save(ctx, &Record{JTI: "succ", Family: family, Subject: testIdentity().Subject, ExpiresAt: time.Now().Add(time.Hour).Unix()})
			var famRevoked *FamilyRevokedError
			assert.ErrorAs(t, err, &famRevoked, "the family must carry a revocation tombstone")
		})
	}
}

func TestRefresh_TenantlessRecordOfSystemUserRefreshes(t *testing.T) {
	for _, tenant := range []string{"", "system"} {
		t.Run("tenant="+tenant, func(t *testing.T) {
			ctx := context.Background()
			inner := NewMemoryRefreshStore()
			stripped := true
			legacy := &rewritingStore{RefreshStore: inner, rewrite: func(r *Record) {
				if stripped {
					r.TenantID = ""
				}
			}}
			issuer := newIssuerWithStore(t, legacy)
			id := &auth.Identity{Subject: "root", TenantID: tenant}

			pair, err := issuer.Mint(ctx, id)
			require.NoError(t, err)
			stripped = false

			rotated, err := issuer.Refresh(ctx, pair.RefreshToken)
			require.NoError(t, err, "a system-tenant user's legacy record still refreshes")

			family, jti := refreshClaimsOf(t, rotated.RefreshToken)
			rec, err := inner.Get(ctx, family, jti)
			require.NoError(t, err)
			require.NotNil(t, rec)
			assert.Equal(t, qrdbsdk.NormalizeTenantID(tenant), rec.TenantID, "the successor record carries the canonical tenant")
		})
	}
}

// TestMint_SystemRecordIsNotLegacy pins that a session minted for the
// system tenant under its empty spelling is stored canonical, so a tenant
// administrator revoking a same-named subject of another tenant leaves it
// live, while the system tenant's own revocation (in either spelling) ends it.
func TestMint_SystemRecordIsNotLegacy(t *testing.T) {
	for _, tc := range refreshStoreCases() {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := tc.newStore(t)
			issuer := newIssuerWithStore(t, store)
			id := &auth.Identity{Subject: "alice"}

			pair, err := issuer.Mint(ctx, id)
			require.NoError(t, err)
			family, jti := refreshClaimsOf(t, pair.RefreshToken)
			rec, err := store.Get(ctx, family, jti)
			require.NoError(t, err)
			require.NotNil(t, rec)
			assert.Equal(t, qrdbsdk.SystemTenantID, rec.TenantID)

			require.NoError(t, issuer.RevokeBySubject(ctx, "tenant-a", "alice"))
			pair, err = issuer.Refresh(ctx, pair.RefreshToken)
			require.NoError(t, err, "another tenant's revocation must not end a system session")

			require.NoError(t, issuer.RevokeBySubject(ctx, "", "alice"))
			_, err = issuer.Refresh(ctx, pair.RefreshToken)
			var revoked *RefreshRevokedError
			require.ErrorAs(t, err, &revoked, "the system tenant's revocation ends it")
		})
	}
}

func TestRefresh_RecordOwnerMismatchRefused(t *testing.T) {
	cases := map[string]func(*Record){
		"subject": func(r *Record) { r.Subject = "mallory" },
		"tenant":  func(r *Record) { r.TenantID = "tenant-b" },
	}
	for name, rewrite := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			inner := NewMemoryRefreshStore()
			issuer := newIssuerWithStore(t, &rewritingStore{RefreshStore: inner, rewrite: rewrite})

			pair, err := issuer.Mint(ctx, testIdentity())
			require.NoError(t, err)

			_, err = issuer.Refresh(ctx, pair.RefreshToken)
			var invalid *InvalidTokenError
			require.ErrorAs(t, err, &invalid)

			family, jti := refreshClaimsOf(t, pair.RefreshToken)
			rec, err := inner.Get(ctx, family, jti)
			require.NoError(t, err)
			require.NotNil(t, rec)
			assert.False(t, rec.Rotated, "a refused refresh rotates nothing")
		})
	}
}
