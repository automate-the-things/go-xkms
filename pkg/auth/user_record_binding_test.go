package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"time"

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


// TestBindToUserRecord_UsernameClaimMustMatchSubject checks that a token
// whose username claim names another account than its subject is refused
// and never takes that account's roles, for every non-handle subject kind.
func TestBindToUserRecord_UsernameClaimMustMatchSubject(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 1, Username: "admin", TenantID: qrdbsdk.SystemTenantID,
		RoleIDs: []string{adminRole}, Lifecycle: qrdbsdk.LifecycleActive,
	}})
	for _, kind := range []string{"", SubjectKindUsername} {
		md := map[string]string{"username": "admin"}
		if kind != "" {
			md[SubjectKindMetadataKey] = kind
		}
		eve := &Identity{Subject: "eve", TenantID: qrdbsdk.SystemTenantID, Metadata: md}
		require.Error(t, bindToUserRecord(context.Background(), users, eve), "kind %q", kind)
		require.Empty(t, eve.Roles, "kind %q", kind)
	}

	// Without a username claim the record is found by the subject and must be its own.
	own := &Identity{Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Metadata: map[string]string{"username": "admin"}}
	require.NoError(t, bindToUserRecord(context.Background(), users, own))
	require.Equal(t, []string{adminRole}, own.Roles)
}

// mismatchedRecords answers every lookup with a record of another username.
type mismatchedRecords struct{}

func (mismatchedRecords) LookupUserRecord(_ context.Context, tenantID, _ string) (*UserRecord, error) {
	return &UserRecord{ID: 9, Username: "admin", TenantID: tenantID, RoleIDs: []string{"admin"}, Active: true}, nil
}

func TestBindToUserRecord_RecordOfAnotherUsernameRefused(t *testing.T) {
	id := &Identity{Subject: "eve", TenantID: qrdbsdk.SystemTenantID}
	require.Error(t, bindToUserRecord(context.Background(), mismatchedRecords{}, id))
	require.Empty(t, id.Roles)
}

func TestBindToUserRecord_UserHandleWithoutUsernameRefused(t *testing.T) {
	id := &Identity{
		Subject:  userHandleSubject(1),
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{SubjectKindMetadataKey: SubjectKindUserHandle},
	}
	require.Error(t, bindToUserRecord(context.Background(), mismatchedRecords{}, id))
	require.Empty(t, id.Roles)
}

// stalledRecords blocks until the lookup's context ends.
type stalledRecords struct{}

func (stalledRecords) LookupUserRecord(ctx context.Context, _, _ string) (*UserRecord, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestBindToUserRecord_StalledLookupTimesOut(t *testing.T) {
	prev := userRecordLookupTimeout
	userRecordLookupTimeout = 50 * time.Millisecond
	t.Cleanup(func() { userRecordLookupTimeout = prev })

	done := make(chan error, 1)
	go func() {
		done <- bindToUserRecord(context.Background(), stalledRecords{}, &Identity{Subject: "bob"})
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled user-record lookup held authentication open")
	}
}

func TestBindToUserRecord_LookupRunsOnTheCallersContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := bindToUserRecord(ctx, stalledRecords{}, &Identity{Subject: "bob"})
	require.ErrorIs(t, err, context.Canceled)
}
