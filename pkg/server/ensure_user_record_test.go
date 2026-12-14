package server

import (
	"context"
	"errors"
	"testing"

	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	"github.com/stretchr/testify/require"
)

// fakeEnsureUsers is a user service holding at most one record, with the
// lookup error it answers settable.
type fakeEnsureUsers struct {
	qrdbuser.UserServicer
	rec       *qrdbuser.User
	lookupErr error
	created   int
	updated   []*qrdbuser.UpdateUserRequest
}

func (u *fakeEnsureUsers) GetUserByUsername(_ context.Context, _, username string) (*qrdbuser.User, error) {
	if u.lookupErr != nil {
		return nil, u.lookupErr
	}
	if u.rec == nil || u.rec.Username != username {
		return nil, &qrdbuser.UserNotFoundError{Lookup: username}
	}
	cp := *u.rec
	return &cp, nil
}

func (u *fakeEnsureUsers) CreateUser(_ context.Context, req *qrdbuser.CreateUserRequest) (*qrdbuser.User, error) {
	u.created++
	u.rec = &qrdbuser.User{ID: 1, Username: req.Username, TenantID: req.TenantID, RoleIDs: req.RoleIDs, Lifecycle: req.Lifecycle}
	return u.rec, nil
}

func (u *fakeEnsureUsers) UpdateUser(_ context.Context, req *qrdbuser.UpdateUserRequest) (*qrdbuser.User, error) {
	u.updated = append(u.updated, req)
	u.rec.RoleIDs = req.RoleIDs
	u.rec.Lifecycle = req.Lifecycle
	return u.rec, nil
}

func TestEnsureUserRecord_CreatesOnlyWhenNotFound(t *testing.T) {
	users := &fakeEnsureUsers{}
	require.NoError(t, ensureUserRecord(context.Background(), users, "system", "desktop-owner", []string{"admin"}))
	require.Equal(t, 1, users.created)

	// Present and correct: nothing written.
	require.NoError(t, ensureUserRecord(context.Background(), users, "system", "desktop-owner", []string{"admin"}))
	require.Equal(t, 1, users.created)
	require.Empty(t, users.updated)
}

func TestEnsureUserRecord_LookupFailureIsNotNotFound(t *testing.T) {
	outage := errors.New("qrdb unavailable")
	users := &fakeEnsureUsers{lookupErr: outage}
	err := ensureUserRecord(context.Background(), users, "system", "desktop-owner", []string{"admin"})
	require.ErrorIs(t, err, outage)
	require.Zero(t, users.created, "a failed lookup must not create a record")
}

func TestEnsureUserRecord_ReconcilesRolesAndLifecycle(t *testing.T) {
	cases := map[string]*qrdbuser.User{
		"wrong roles": {ID: 3, Username: "desktop-owner", RoleIDs: []string{"viewer"}, Lifecycle: qrdbuser.LifecycleActive},
		"inactive":    {ID: 3, Username: "desktop-owner", RoleIDs: []string{"admin"}, Lifecycle: qrdbuser.LifecycleDisabled},
	}
	for name, rec := range cases {
		t.Run(name, func(t *testing.T) {
			users := &fakeEnsureUsers{rec: rec}
			require.NoError(t, ensureUserRecord(context.Background(), users, "system", "desktop-owner", []string{"admin"}))
			require.Zero(t, users.created)
			require.Len(t, users.updated, 1)
			require.Equal(t, uint64(3), users.updated[0].ID)
			require.Equal(t, []string{"admin"}, users.updated[0].RoleIDs)
			require.Equal(t, qrdbuser.LifecycleActive, users.updated[0].Lifecycle)
		})
	}
}
