// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package scope_test

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]scope.Scope{
		"tenant": scope.Tenant, " User ": scope.User, "SERVICE": scope.Service,
	} {
		got, err := scope.Parse(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	for _, in := range []string{"", "shared", "users", "tenant/x"} {
		_, err := scope.Parse(in)
		var invalid *scope.InvalidScopeError
		require.ErrorAs(t, err, &invalid, in)
		assert.Equal(t, in, invalid.Value)
	}
}

func TestTenantName(t *testing.T) {
	assert.Equal(t, scope.SystemTenant, scope.TenantName(""))
	assert.Equal(t, scope.SystemTenant, scope.TenantName(scope.SystemTenant))
	assert.Equal(t, "acme", scope.TenantName("acme"))
	assert.True(t, scope.IsSystem(""))
	assert.False(t, scope.IsSystem("acme"))
}

func TestPrefix_Layout(t *testing.T) {
	shared, err := scope.SharedPrefix("acme", "staticpw")
	require.NoError(t, err)
	assert.Equal(t, "acme/staticpw/shared/", shared)

	personal, err := scope.PersonalPrefix("acme", "staticpw", "alice")
	require.NoError(t, err)
	assert.Equal(t, "acme/staticpw/users/alice/", personal)

	service, err := scope.Prefix("acme", "ssh", scope.Service, "ci")
	require.NoError(t, err)
	assert.Equal(t, "acme/ssh/services/ci/", service)

	system, err := scope.SharedPrefix("", "tpm-policies")
	require.NoError(t, err)
	assert.Equal(t, "system/tpm-policies/shared/", system)

	suffix, err := scope.SharedSuffix("tpm-policies")
	require.NoError(t, err)
	assert.Equal(t, "/tpm-policies/shared/", suffix)
}

// A personal prefix of one user is never a prefix of another's, even when one
// subject is a prefix of the other: the trailing separator closes it.
func TestPrefix_UsersDoNotOverlap(t *testing.T) {
	al, err := scope.PersonalPrefix("acme", "staticpw", "al")
	require.NoError(t, err)
	alice, err := scope.PersonalPrefix("acme", "staticpw", "alice")
	require.NoError(t, err)
	assert.NotContains(t, alice, al)
}

func TestPrefix_RefusesUnsafeSegments(t *testing.T) {
	cases := []struct {
		name, tenant, feature, owner string
		sc                           scope.Scope
		field                        string
	}{
		{"tenant slash", "a/b", "f", "", scope.Tenant, "tenant"},
		{"tenant colon", "a:b", "f", "", scope.Tenant, "tenant"},
		{"feature empty", "a", "", "", scope.Tenant, "feature"},
		{"owner empty", "a", "f", "", scope.User, "owner"},
		{"owner traversal", "a", "f", "..", scope.User, "owner"},
		{"owner slash", "a", "f", "x/y", scope.Service, "owner"},
		{"owner nul", "a", "f", "x\x00", scope.User, "owner"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := scope.Prefix(tc.tenant, tc.feature, tc.sc, tc.owner)
			var seg *scope.InvalidSegmentError
			require.ErrorAs(t, err, &seg)
			assert.Equal(t, tc.field, seg.Field)
		})
	}
	_, err := scope.Prefix("a", "f", scope.Scope("bogus"), "x")
	var invalid *scope.InvalidScopeError
	require.ErrorAs(t, err, &invalid)
	_, err = scope.SharedSuffix("")
	require.Error(t, err)
}

func TestFeaturePrefixAndScopeRoot(t *testing.T) {
	for sc, want := range map[scope.Scope]string{
		scope.Tenant:  "ssh/shared/",
		scope.User:    "ssh/users/alice/",
		scope.Service: "ssh/services/alice/",
	} {
		got, err := scope.FeaturePrefix("ssh", sc, "alice")
		require.NoError(t, err)
		assert.Equal(t, want, got)

		full, err := scope.Prefix("acme", "ssh", sc, "alice")
		require.NoError(t, err)
		assert.Equal(t, "acme/"+want, full, "Prefix is the tenant root plus FeaturePrefix")
	}
	for sc, want := range map[scope.Scope]string{
		scope.Tenant: "ssh/shared/", scope.User: "ssh/users/", scope.Service: "ssh/services/",
	} {
		got, err := scope.ScopeRoot("ssh", sc)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}

	root, err := scope.TenantRoot("")
	require.NoError(t, err)
	assert.Equal(t, "system/", root)

	_, err = scope.FeaturePrefix("", scope.Tenant, "")
	require.Error(t, err)
	_, err = scope.FeaturePrefix("ssh", scope.User, "")
	require.Error(t, err)
	_, err = scope.FeaturePrefix("ssh", "bogus", "x")
	require.Error(t, err)
	_, err = scope.ScopeRoot("ssh", "bogus")
	require.Error(t, err)
	_, err = scope.ScopeRoot("a/b", scope.User)
	require.Error(t, err)
	_, err = scope.TenantRoot("a/b")
	require.Error(t, err)
}

func TestPrincipalOf(t *testing.T) {
	root := scope.PrincipalOf(&auth.Identity{Subject: "root", TenantID: scope.SystemTenant})
	assert.True(t, root.Authenticated)
	assert.Equal(t, scope.SystemTenant, root.TenantID)
	assert.Equal(t, "root", root.Subject)

	alice := scope.PrincipalFromContext(auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"}))
	assert.True(t, alice.Authenticated)
	assert.Equal(t, "acme", alice.TenantID)
	assert.Equal(t, "alice", alice.Subject)

	// An empty tenant is the system tenant's scope name.
	assert.Equal(t, scope.SystemTenant, scope.PrincipalOf(&auth.Identity{Subject: "x"}).TenantID)
}

// TestPrincipalOf_NoIdentity checks an absent identity is never the
// platform: it is the unauthenticated principal, refused every object,
// the system tenant's own included.
func TestPrincipalOf_NoIdentity(t *testing.T) {
	anonymous := scope.PrincipalOf(nil)
	assert.False(t, anonymous.Authenticated)
	assert.Equal(t, scope.Principal{}, scope.PrincipalFromContext(context.Background()))

	for _, target := range []scope.Target{
		{TenantID: "", Scope: scope.Tenant},
		{TenantID: scope.SystemTenant, Scope: scope.Tenant},
		{TenantID: "a", Scope: scope.Tenant},
		{TenantID: "", Scope: scope.User, Owner: ""},
	} {
		var unauthenticated *scope.UnauthenticatedError
		err := anonymous.Authorize(target)
		require.ErrorAs(t, err, &unauthenticated)
		assert.ErrorIs(t, err, scope.ErrRefused)
		assert.Equal(t, scope.TenantName(target.TenantID), unauthenticated.TargetTenantID)
		assert.NotEmpty(t, err.Error())
	}
}

func TestAuthorize(t *testing.T) {
	alice := scope.Principal{TenantID: "a", Subject: "7", UserID: 7, Authenticated: true}
	root := scope.PrincipalOf(boundIdentity(scope.SystemTenant, 1, "root"))

	allowed := []struct {
		name string
		p    scope.Principal
		t    scope.Target
	}{
		{"tenant user sees shared", alice, scope.Target{TenantID: "a", Scope: scope.Tenant}},
		{"user sees own personal", alice, scope.Target{TenantID: "a", Scope: scope.User, Owner: "7"}},
		{"system sees own shared", root, scope.Target{TenantID: "", Scope: scope.Tenant}},
		{"system sees own shared by name", root, scope.Target{TenantID: scope.SystemTenant, Scope: scope.Tenant}},
		{"system sees own personal", root, scope.Target{TenantID: "", Scope: scope.User, Owner: "1"}},
		{"service permission", withService(alice), scope.Target{TenantID: "a", Scope: scope.Service, Owner: "ci"}},
	}
	for _, tc := range allowed {
		assert.NoError(t, tc.p.Authorize(tc.t), tc.name)
	}

	refused := []struct {
		name string
		p    scope.Principal
		t    scope.Target
		want any
	}{
		{"other tenant shared", alice, scope.Target{TenantID: "b", Scope: scope.Tenant}, &scope.CrossTenantError{}},
		{"tenant to system", alice, scope.Target{TenantID: "", Scope: scope.Tenant}, &scope.CrossTenantError{}},
		{"other user personal", alice, scope.Target{TenantID: "a", Scope: scope.User, Owner: "8"}, &scope.CrossUserError{}},
		{"same subject other tenant", alice, scope.Target{TenantID: "b", Scope: scope.User, Owner: "7"}, &scope.CrossTenantError{}},
		{"system to tenant shared", root, scope.Target{TenantID: "a", Scope: scope.Tenant}, &scope.CrossTenantError{}},
		{"system to tenant service", withService(root), scope.Target{TenantID: "a", Scope: scope.Service, Owner: "ci"}, &scope.CrossTenantError{}},
		{"system to user personal", root, scope.Target{TenantID: "a", Scope: scope.User, Owner: "1"}, &scope.CrossTenantError{}},
		{"system to other personal", root, scope.Target{TenantID: "", Scope: scope.User, Owner: "2"}, &scope.CrossUserError{}},
		{"service without permission", alice, scope.Target{TenantID: "a", Scope: scope.Service, Owner: "alice"}, &scope.ServiceScopeError{}},
		{"unauthenticated", scope.Principal{TenantID: "a", Subject: "alice"}, scope.Target{TenantID: "a", Scope: scope.Tenant}, &scope.UnauthenticatedError{}},
	}
	for _, tc := range refused {
		err := tc.p.Authorize(tc.t)
		require.Error(t, err, tc.name)
		assert.ErrorIs(t, err, scope.ErrRefused, tc.name)
		assert.IsType(t, tc.want, err, tc.name)
		assert.NotEmpty(t, err.Error())
	}

	var invalid *scope.InvalidScopeError
	err := alice.Authorize(scope.Target{TenantID: "a", Scope: "bogus"})
	require.ErrorAs(t, err, &invalid)
	assert.False(t, errors.Is(err, scope.ErrRefused))
}

// boundIdentity returns an identity of tenantID bound to account userID, as
// go-qrdb binds a resolved account: Subject becomes UserSubject(userID).
func boundIdentity(tenantID string, userID uint64, username string) *auth.Identity {
	id := &auth.Identity{TenantID: tenantID}
	id.BindUser(userID, username)
	return id
}

// TestAuthorize_OwnerIsTheBoundAccount: a personal object is reached only by
// the bound account that owns it (go-qrdb's OwnObject rule), never by a
// presented name, and the refusal carries go-qrdb's ObjectOwnerDeniedError.
func TestAuthorize_OwnerIsTheBoundAccount(t *testing.T) {
	alice := scope.PrincipalOf(boundIdentity("a", 7, "alice"))
	require.Equal(t, "7", alice.Subject)

	assert.NoError(t, alice.Authorize(scope.Target{TenantID: "a", Scope: scope.User, Owner: "7"}))

	// A holder with no bound account whose presented name reads "7".
	holder := scope.PrincipalOf(&auth.Identity{Subject: "7", TenantID: "a"})

	refused := []struct {
		name string
		p    scope.Principal
		t    scope.Target
	}{
		{"other account", alice, scope.Target{TenantID: "a", Scope: scope.User, Owner: "8"}},
		{"no recorded owner", alice, scope.Target{TenantID: "a", Scope: scope.User, Owner: ""}},
		{"unbound holder named as the owner", holder, scope.Target{TenantID: "a", Scope: scope.User, Owner: "7"}},
	}
	for _, tc := range refused {
		err := tc.p.Authorize(tc.t)
		require.Error(t, err, tc.name)
		assert.IsType(t, &scope.CrossUserError{}, err, tc.name)
		assert.ErrorIs(t, err, scope.ErrRefused, tc.name)
		var denied *qrdbsdk.ObjectOwnerDeniedError
		require.ErrorAs(t, err, &denied, tc.name)
		assert.Equal(t, tc.t.Owner, denied.Owner, tc.name)
		assert.Equal(t, "scope.authorize", denied.Op, tc.name)
	}
}

// TestAuthorize_UnboundOwnerReachesOwnPersonal: a caller with no bound
// account (UserID 0) whose personal objects are recorded under its Subject,
// as the SSH and credential stores record them, reaches its own objects;
// another name, an empty owner and an account-id owner stay refused.
func TestAuthorize_UnboundOwnerReachesOwnPersonal(t *testing.T) {
	bob := scope.PrincipalOf(&auth.Identity{Subject: "bob", TenantID: "a"})
	require.Zero(t, bob.UserID)

	assert.NoError(t, bob.Authorize(scope.Target{TenantID: "a", Scope: scope.User, Owner: "bob"}))

	for _, tc := range []struct {
		name string
		p    scope.Principal
		t    scope.Target
		want error
	}{
		{"other name", bob, scope.Target{TenantID: "a", Scope: scope.User, Owner: "alice"}, &scope.CrossUserError{}},
		{"no recorded owner", bob, scope.Target{TenantID: "a", Scope: scope.User, Owner: ""}, &scope.CrossUserError{}},
		{"empty subject", scope.Principal{TenantID: "a", Authenticated: true}, scope.Target{TenantID: "a", Scope: scope.User, Owner: ""}, &scope.CrossUserError{}},
		{"same name other tenant", bob, scope.Target{TenantID: "b", Scope: scope.User, Owner: "bob"}, &scope.CrossTenantError{}},
	} {
		err := tc.p.Authorize(tc.t)
		require.Error(t, err, tc.name)
		assert.IsType(t, tc.want, err, tc.name)
		assert.ErrorIs(t, err, scope.ErrRefused, tc.name)
	}
}

func TestPrincipalOf_CarriesUserID(t *testing.T) {
	assert.Equal(t, uint64(7), scope.PrincipalOf(boundIdentity("a", 7, "alice")).UserID)
	assert.Zero(t, scope.PrincipalOf(&auth.Identity{Subject: "alice", TenantID: "a"}).UserID)
}

// TestOwnerContext: a User-scope target's owner is put on the context for
// go-qrdb's ABAC resource.owner; other scopes carry none.
func TestOwnerContext(t *testing.T) {
	id := boundIdentity("acme", 7, "alice")
	ctx := qrdbsdk.WithIdentity(context.Background(), id)

	tests := []struct {
		name      string
		target    scope.Target
		wantOwner string
		wantOK    bool
	}{
		{"user scope with owner", scope.Target{TenantID: "acme", Scope: scope.User, Owner: "7"}, "7", true},
		{"tenant scope", scope.Target{TenantID: "acme", Scope: scope.Tenant, Owner: "7"}, "", false},
		{"service scope", scope.Target{TenantID: "acme", Scope: scope.Service, Owner: "ci"}, "", false},
		{"user scope without owner", scope.Target{TenantID: "acme", Scope: scope.User}, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := scope.OwnerContext(ctx, tc.target)
			owner, ok := qrdbsdk.ResourceOwnerFromContext(got)
			assert.Equal(t, tc.wantOK, ok)
			assert.Equal(t, tc.wantOwner, owner)
			assert.Same(t, id, qrdbsdk.IdentityFromContext(got))
			p := scope.PrincipalFromContext(got)
			assert.Equal(t, "acme", p.TenantID)
			assert.Equal(t, uint64(7), p.UserID)
		})
	}
}

func withService(p scope.Principal) scope.Principal {
	p.ServiceAccess = true
	return p
}

func TestInvalidSegmentError_Unwrap(t *testing.T) {
	_, err := scope.SharedPrefix("a:b", "f")
	var seg *scope.InvalidSegmentError
	require.ErrorAs(t, err, &seg)
	require.Error(t, errors.Unwrap(err))
	assert.Contains(t, err.Error(), "a:b")
}
