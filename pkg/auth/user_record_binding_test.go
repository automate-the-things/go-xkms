package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
)

// tenantCheckedUsers answers GetUserByUsername with one record after the same
// tenant reconciliation the node's routing user service applies.
type tenantCheckedUsers struct {
	qrdbsdk.UserServicer
	user *qrdbsdk.User
}

func (u tenantCheckedUsers) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbsdk.User, error) {
	effective, err := qrdbsdk.EffectiveTenant(ctx, tenantID, "get user")
	if err != nil {
		return nil, err
	}
	if effective != u.user.TenantID || username != u.user.Username {
		return nil, &qrdbsdk.UserNotFoundError{}
	}
	rec := *u.user
	return &rec, nil
}

func userHandleSubject(id uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], id)
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func TestBindToUserRecord_ReusedUsernameDoesNotGrantTheNewAccountsRoles(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	// The username "alice" now belongs to account 2; the token was minted for account 1.
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 2, Username: "alice", TenantID: qrdbsdk.SystemTenantID,
		RoleIDs: []string{adminRole}, Lifecycle: qrdbsdk.LifecycleActive,
	}})

	stale := &Identity{
		Subject:  userHandleSubject(1),
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{"username": "alice", SubjectKindMetadataKey: SubjectKindUserHandle},
	}
	require.Error(t, bindToUserRecord(context.Background(), users, stale))
	require.Empty(t, stale.Roles)

	current := &Identity{
		Subject:  userHandleSubject(2),
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{"username": "alice", SubjectKindMetadataKey: SubjectKindUserHandle},
	}
	require.NoError(t, bindToUserRecord(context.Background(), users, current))
	require.Equal(t, []string{adminRole}, current.Roles)
}

func TestBindToUserRecord_LooksUpInTheTokensTenant(t *testing.T) {
	const tenantID = "tenant-a"
	role := qrdbsdk.SystemRoleID(tenantID, qrdbsdk.RoleNameAdmin)
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 7, Username: "bob", TenantID: tenantID,
		RoleIDs: []string{role}, Lifecycle: qrdbsdk.LifecycleActive,
	}})

	id := &Identity{Subject: "bob", TenantID: tenantID}
	require.NoError(t, bindToUserRecord(context.Background(), users, id))
	require.Equal(t, []string{role}, id.Roles)
	require.Equal(t, tenantID, id.TenantID)
}
