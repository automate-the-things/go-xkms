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

package auth

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeRBACClient is a narrow in-memory stand-in for qrdbtransport.RBACClient.
// It records the last Authorize call so tests can assert the Authorizer
// projects the xkms Identity and target tenant correctly, and it returns a
// pre-programmed decision.
type fakeRBACClient struct {
	err   error
	perms []qrdbtransport.PermissionInfo
	own   []qrdbtransport.PermissionInfo

	// ownIdentity is the identity ListOwnPermissions found on ctx;
	// listCalls counts the identity-argument ListPermissions calls.
	ownIdentity *Identity
	listCalls   int

	lastIdentity *qrdbtransport.Identity
	lastResource string
	lastAction   string
	lastTenant   string
}

func (f *fakeRBACClient) Authorize(ctx context.Context, identity *qrdbtransport.Identity, resource, action string) error {
	f.lastIdentity = identity
	f.lastResource = resource
	f.lastAction = action
	f.lastTenant, _ = qrdbsdk.TenantFromContext(ctx)
	return f.err
}

func (f *fakeRBACClient) ListPermissions(ctx context.Context, identity *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	f.listCalls++
	f.lastIdentity = identity
	f.lastTenant, _ = qrdbsdk.TenantFromContext(ctx)
	return f.perms, f.err
}

func (f *fakeRBACClient) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	f.ownIdentity = GetIdentity(ctx)
	f.lastTenant, _ = qrdbsdk.TenantFromContext(ctx)
	return f.own, f.err
}

// CallerScopedListing declares that ListOwnPermissions answers for the
// identity on ctx, as go-qrdb's embedded client does.
func (f *fakeRBACClient) CallerScopedListing() bool { return true }

func TestNewAuthorizer_NilRBAC_Disabled(t *testing.T) {
	a := NewAuthorizer(nil)
	require.NotNil(t, a)
	assert.False(t, a.Enabled())
}

func TestNewAuthorizer_Enabled(t *testing.T) {
	a := NewAuthorizer(&fakeRBACClient{})
	assert.True(t, a.Enabled())
}

// TestAuthorizer_Enabled_NilReceiver proves Enabled tolerates a nil
// *Authorizer (the documented "no Authorizer configured" shape) without
// panicking.
func TestAuthorizer_Enabled_NilReceiver(t *testing.T) {
	var a *Authorizer
	assert.False(t, a.Enabled())
}

// TestAuthorizer_Authorize_Disabled_AllowsAll proves that a disabled
// Authorizer (nil RBAC client) allows every request, including one with a
// nil identity, preserving legacy "RBAC disabled => allow all" behavior.
func TestAuthorizer_Authorize_Disabled_AllowsAll(t *testing.T) {
	a := NewAuthorizer(nil)
	err := a.Authorize(context.Background(), nil, "key", "read")
	assert.NoError(t, err)
}

func TestAuthorizer_Authorize_NilIdentity(t *testing.T) {
	a := NewAuthorizer(&fakeRBACClient{})
	err := a.Authorize(context.Background(), nil, "key", "read")
	assert.ErrorIs(t, err, ErrUnauthenticated)
}

func TestAuthorizer_Authorize_Allowed(t *testing.T) {
	fake := &fakeRBACClient{}
	a := NewAuthorizer(fake)
	identity := &Identity{
		Subject:  "alice",
		TenantID: "tenant-a",
		Roles:    []string{"admin"},
		Metadata: map[string]string{"k": "v"},
	}

	err := a.Authorize(context.Background(), identity, "key", "read")
	require.NoError(t, err)
	require.NotNil(t, fake.lastIdentity)
	assert.Equal(t, "alice", fake.lastIdentity.Subject)
	assert.Equal(t, "tenant-a", fake.lastIdentity.TenantID)
	assert.Equal(t, []string{"admin"}, fake.lastIdentity.Roles)
	assert.Equal(t, "v", fake.lastIdentity.Metadata["k"])
	assert.Equal(t, "key", fake.lastResource)
	assert.Equal(t, "read", fake.lastAction)
	assert.Equal(t, "tenant-a", fake.lastTenant)
}

// TestAuthorizer_Authorize_EmptyTenantDefaultsToSystem proves an identity
// with an unset TenantID is normalized to the system tenant both on the
// projected qrdb identity and on the request-scoped tenant context, matching
// IsCrossTenant's treatment of an unset tenant as the privileged platform
// scope.
func TestAuthorizer_Authorize_EmptyTenantDefaultsToSystem(t *testing.T) {
	fake := &fakeRBACClient{}
	a := NewAuthorizer(fake)
	identity := &Identity{Subject: "root"}

	err := a.Authorize(context.Background(), identity, "tenant", "create")
	require.NoError(t, err)
	assert.Equal(t, qrdbsdk.SystemTenantID, fake.lastIdentity.TenantID)
	assert.Equal(t, qrdbsdk.SystemTenantID, fake.lastTenant)
}

// scopedPermissions is one permission of every scope qrdb reports.
var scopedPermissions = []qrdbtransport.PermissionInfo{
	{Name: "keys:sign", Scope: qrdbtransport.PermissionScopeSelf},
	{Name: "tenants:list:cross", Scope: qrdbtransport.PermissionScopeCross},
	{Name: "passwords:read", Scope: qrdbtransport.PermissionScopeTenantOnly},
	{Name: "pin:read", Scope: qrdbtransport.PermissionScopeSelfStrict},
}

func TestAuthorizer_ListPermissions_CallerScopedListingUnfiltered(t *testing.T) {
	fake := &fakeRBACClient{own: scopedPermissions}
	a := NewAuthorizer(fake)

	// (a) A tenant caller gets every name go-qrdb listed for it, in
	// go-qrdb's order, the cross-scope one included.
	caller := &Identity{Subject: "alice", TenantID: "acme"}
	got, err := a.ListPermissions(context.Background(), caller)
	require.NoError(t, err)
	assert.Equal(t, []string{"keys:sign", "tenants:list:cross", "passwords:read", "pin:read"}, got)
	require.NotNil(t, fake.ownIdentity)
	assert.Equal(t, "alice", fake.ownIdentity.Subject)
	assert.Equal(t, "acme", fake.ownIdentity.TenantID)
	assert.Equal(t, "acme", fake.lastTenant)

	// (b) A caller with no tenant is bound to the system tenant on ctx,
	// and its tenant-only permission is not dropped. The caller's own
	// identity is not mutated.
	root := &Identity{Subject: "root"}
	got, err = a.ListPermissions(context.Background(), root)
	require.NoError(t, err)
	assert.Contains(t, got, "passwords:read")
	require.NotNil(t, fake.ownIdentity)
	assert.Equal(t, "root", fake.ownIdentity.Subject)
	assert.Equal(t, qrdbsdk.SystemTenantID, fake.ownIdentity.TenantID)
	assert.Equal(t, qrdbsdk.SystemTenantID, fake.lastTenant)
	assert.Empty(t, root.TenantID)

	// (c) The identity-argument listing is never called.
	assert.Zero(t, fake.listCalls)
}

func TestAuthorizer_ListPermissions_Disabled_ReturnsEveryPermission(t *testing.T) {
	a := NewAuthorizer(nil)

	got, err := a.ListPermissions(context.Background(), nil)
	require.NoError(t, err)
	assert.Len(t, got, len(qrdbsdk.AllPermissions()))
	assert.Contains(t, got, "keys:sign")
}

func TestAuthorizer_ListPermissions_NilIdentity(t *testing.T) {
	a := NewAuthorizer(&fakeRBACClient{})

	_, err := a.ListPermissions(context.Background(), nil)
	assert.ErrorIs(t, err, ErrUnauthenticated)
}

func TestAuthorizer_ListPermissions_RBACError(t *testing.T) {
	rbacErr := errors.New("rbac unavailable")
	a := NewAuthorizer(&fakeRBACClient{err: rbacErr})

	_, err := a.ListPermissions(context.Background(), &Identity{Subject: "alice", TenantID: "acme"})
	var listErr *PermissionListError
	require.ErrorAs(t, err, &listErr)
	assert.ErrorIs(t, err, rbacErr)
}

func TestAuthorizer_Authorize_Denied(t *testing.T) {
	denyErr := errors.New("permission denied")
	fake := &fakeRBACClient{err: denyErr}
	a := NewAuthorizer(fake)
	identity := &Identity{Subject: "mallory", TenantID: "tenant-a"}

	err := a.Authorize(context.Background(), identity, "key", "delete")
	assert.ErrorIs(t, err, denyErr)
}
