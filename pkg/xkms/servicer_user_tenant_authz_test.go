package xkms

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestCreateUser_ForeignTenantRefusedWithoutTarget proves a create naming a
// tenant other than the caller's is refused with go-qrdb's denial when no
// target-aware authorizer is wired, even on the certificate-only path that
// mints no invitation, and nothing is created.
func TestCreateUser_ForeignTenantRefusedWithoutTarget(t *testing.T) {
	svc, created, ctx := inviteAuthzService(t, permUsersCreate)

	resp, err := svc.CreateUser(ctx, &transport.CreateUserRequest{Username: "mallory", WithoutEmailLoginKey: true, TenantID: "tenant-b"})
	require.Error(t, err)
	assert.Nil(t, resp)
	var denied *qrdbsdk.PermissionDeniedError
	assert.True(t, errors.As(err, &denied), "want a PermissionDeniedError, got %v", err)
	assert.Equal(t, 0, *created, "no user may be created in another tenant")
}

// TestCreateUser_ForeignTenantDecidedByTarget proves the named foreign
// tenant is go-qrdb's decision through the target-aware authorizer under
// users:create on that tenant: allowed, the user is created; denied, the
// denial is returned and nothing more is created.
func TestCreateUser_ForeignTenantDecidedByTarget(t *testing.T) {
	svc, created, _ := inviteAuthzService(t, permUsersCreate)
	rec := &targetRecorder{}
	svc.SetTenantTargetAuthorizer(rec)
	t.Cleanup(func() { svc.SetTenantTargetAuthorizer(nil) })
	system := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID})
	req := &transport.CreateUserRequest{Username: "erin", WithoutEmailLoginKey: true, TenantID: "tenant-b"}

	resp, err := svc.CreateUser(system, req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	assert.Equal(t, 1, *created)
	assert.Equal(t, "tenant-b", rec.tenant)
	assert.Equal(t, qrdbsdk.PermissionUsersCreate, rec.perm)

	rec.err = &qrdbsdk.PermissionDeniedError{}
	resp, err = svc.CreateUser(system, req)
	require.Error(t, err)
	assert.Nil(t, resp)
	var denied *qrdbsdk.PermissionDeniedError
	assert.True(t, errors.As(err, &denied), "want a PermissionDeniedError, got %v", err)
	assert.Equal(t, 1, *created, "a denied create may not create a user")
}

// TestCreateUser_ForeignTenantRBACDisabled: with RBAC disabled a foreign
// tenant is still go-qrdb's users:create decision on that tenant: refused
// with no target authorizer, asked of the target when one is wired.
func TestCreateUser_ForeignTenantRBACDisabled(t *testing.T) {
	svc, created, _ := inviteAuthzService(t)
	system := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID})
	req := &transport.CreateUserRequest{Username: "mallory", WithoutEmailLoginKey: true, TenantID: "tenant-b"}

	resp, err := svc.CreateUser(system, req)
	require.Error(t, err)
	assert.Nil(t, resp)
	var denied *qrdbsdk.PermissionDeniedError
	assert.True(t, errors.As(err, &denied), "want a PermissionDeniedError, got %v", err)
	assert.Equal(t, 0, *created, "no user may be created in another tenant with RBAC disabled")

	rec := &targetRecorder{err: &qrdbsdk.PermissionDeniedError{}}
	svc.SetTenantTargetAuthorizer(rec)
	t.Cleanup(func() { svc.SetTenantTargetAuthorizer(nil) })
	_, err = svc.CreateUser(system, req)
	require.Error(t, err)
	assert.Equal(t, "tenant-b", rec.tenant)
	assert.Equal(t, qrdbsdk.PermissionUsersCreate, rec.perm)
	assert.Equal(t, 0, *created, "the target's refusal must hold with RBAC disabled")

	own := &transport.CreateUserRequest{Username: "alice", WithoutEmailLoginKey: true, TenantID: qrdbsdk.SystemTenantID}
	_, err = svc.CreateUser(system, own)
	require.NoError(t, err)
	assert.Equal(t, 1, *created, "the caller's own tenant stays open with RBAC disabled")
}

// TestCreateUser_OwnTenantNotAskedOfTarget proves a create in the caller's
// own tenant, named or left empty, stays the transport gate's decision and
// is not put to the target-aware authorizer.
func TestCreateUser_OwnTenantNotAskedOfTarget(t *testing.T) {
	svc, created, ctx := inviteAuthzService(t, permUsersCreate)
	svc.SetTenantTargetAuthorizer(&targetRecorder{err: errors.New("target is not asked")})
	t.Cleanup(func() { svc.SetTenantTargetAuthorizer(nil) })

	for _, tenant := range []string{"tenant-1", ""} {
		resp, err := svc.CreateUser(ctx, &transport.CreateUserRequest{Username: "erin", WithoutEmailLoginKey: true, TenantID: tenant})
		require.NoError(t, err, "tenant %q", tenant)
		require.NotNil(t, resp)
	}
	assert.Equal(t, 2, *created)
}
