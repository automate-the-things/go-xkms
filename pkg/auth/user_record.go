package auth

import (
	"context"
	"errors"

	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// UserRecord is the part of a go-qrdb user record an authenticated
// principal is bound to: its account and the roles the record holds.
type UserRecord struct {
	ID       uint64
	Username string
	TenantID string
	RoleIDs  []string
	Active   bool
}

// UserRecordLookup resolves a principal's go-qrdb user record by its
// tenant-scoped username. A principal's roles come only from this record,
// never from an authenticator's claims.
type UserRecordLookup interface {
	LookupUserRecord(ctx context.Context, tenantID, username string) (*UserRecord, error)
}

// userNotFound reports whether err says the account does not exist.
func userNotFound(err error) bool {
	var nf *qrdbtransport.UserNotFoundError
	return errors.As(err, &nf)
}

// UserServiceRecords looks records up in an embedded node's user service.
func UserServiceRecords(users qrdbuser.UserServicer) UserRecordLookup {
	return userServiceRecords{users: users}
}

type userServiceRecords struct{ users qrdbuser.UserServicer }

func (u userServiceRecords) LookupUserRecord(ctx context.Context, tenantID, username string) (*UserRecord, error) {
	rec, err := u.users.GetUserByUsername(ctx, tenantID, username)
	if userNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &UserRecord{
		ID:       rec.ID,
		Username: rec.Username,
		TenantID: rec.TenantID,
		RoleIDs:  append([]string(nil), rec.RoleIDs...),
		Active:   rec.Lifecycle == qrdbuser.LifecycleActive,
	}, nil
}

// UserClientRecords looks records up through a go-qrdb client's user API.
func UserClientRecords(users qrdbtransport.UserClient) UserRecordLookup {
	return userClientRecords{users: users}
}

type userClientRecords struct{ users qrdbtransport.UserClient }

func (u userClientRecords) LookupUserRecord(ctx context.Context, tenantID, username string) (*UserRecord, error) {
	rec, err := u.users.GetUserByUsername(ctx, tenantID, username)
	if userNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &UserRecord{
		ID:       rec.ID,
		Username: rec.Username,
		TenantID: rec.TenantID,
		RoleIDs:  append([]string(nil), rec.RoleIDs...),
		Active:   rec.Lifecycle == string(qrdbuser.LifecycleActive),
	}, nil
}
