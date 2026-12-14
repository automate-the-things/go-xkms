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


// TestBindToUserRecord_UsernameClaimMustBeTheSubject checks that a token
// whose username claim names another account than its subject never takes
// on that account's roles, whatever its subject kind says.
func TestBindToUserRecord_UsernameClaimMustBeTheSubject(t *testing.T) {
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
		require.ErrorIs(t, bindToUserRecord(context.Background(), users, eve), errSubjectRecordMismatch, "kind %q", kind)
		require.Empty(t, eve.Roles, "kind %q", kind)
	}

	admin := &Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{"username": "admin", SubjectKindMetadataKey: SubjectKindUsername},
	}
	require.NoError(t, bindToUserRecord(context.Background(), users, admin))
	require.Equal(t, []string{adminRole}, admin.Roles)
}

// mismatchedRecords answers every lookup with a record of another username.
type mismatchedRecords struct{ rec UserRecord }

func (m mismatchedRecords) LookupUserRecord(context.Context, string, string) (*UserRecord, error) {
	rec := m.rec
	return &rec, nil
}

// TestBindToUserRecord_RecordMustBeTheSubjects checks that a record whose
// username is not the token's subject grants nothing.
func TestBindToUserRecord_RecordMustBeTheSubjects(t *testing.T) {
	users := mismatchedRecords{rec: UserRecord{ID: 1, Username: "admin", TenantID: qrdbsdk.SystemTenantID, RoleIDs: []string{"r"}, Active: true}}
	id := &Identity{Subject: "eve", TenantID: qrdbsdk.SystemTenantID}
	require.ErrorIs(t, bindToUserRecord(context.Background(), users, id), errSubjectRecordMismatch)
	require.Empty(t, id.Roles)
}

// stalledRecords blocks until its context ends and reports whether the
// context carried a deadline.
type stalledRecords struct{ hadDeadline chan bool }

func (s stalledRecords) LookupUserRecord(ctx context.Context, _, _ string) (*UserRecord, error) {
	_, ok := ctx.Deadline()
	s.hadDeadline <- ok
	<-ctx.Done()
	return nil, ctx.Err()
}

// TestBindToUserRecord_LookupHasADeadline checks that a user-record lookup
// runs under a deadline, so a stalled store fails authentication instead
// of blocking it.
func TestBindToUserRecord_LookupHasADeadline(t *testing.T) {
	users := stalledRecords{hadDeadline: make(chan bool, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- bindToUserRecord(ctx, users, &Identity{Subject: "bob", TenantID: qrdbsdk.SystemTenantID})
	}()
	require.True(t, <-users.hadDeadline)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}
