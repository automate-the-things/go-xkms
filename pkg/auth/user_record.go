package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"google.golang.org/grpc/metadata"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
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

// userRecordLookupTimeout bounds one user-record lookup, so a stalled
// go-qrdb call cannot hold an authentication open.
var userRecordLookupTimeout = 10 * time.Second

// UserRecordLookup resolves a principal's go-qrdb user record by its
// tenant-scoped username. A principal's roles come only from this record,
// never from an authenticator's claims.
type UserRecordLookup interface {
	LookupUserRecord(ctx context.Context, tenantID, username string) (*UserRecord, error)
}

// bindToUserRecord replaces identity's roles with those of the go-qrdb user
// record its username (or, without one, its subject) names in its tenant.
// No lookup or no record leaves it with no role; an inactive record fails.
// bindToUserRecord replaces identity's roles with those of the go-qrdb user
// record its subject names in its tenant. The record must be the subject's
// own: a user-handle subject must decode to the record's ID (the record is
// found by the token's username claim), and any other subject must equal
// the record's username (the record is found by the subject; a username
// claim that disagrees with it is refused). No lookup or no record leaves
// the identity with no role; an inactive record fails. The lookup runs
// under ctx, bounded by userRecordLookupTimeout.
func bindToUserRecord(ctx context.Context, users UserRecordLookup, identity *Identity) error {
	identity.Roles = nil
	if users == nil {
		return nil
	}
	tenantID := identity.TenantID
	if tenantID == "" {
		tenantID = qrdbsdk.SystemTenantID
	}
	byHandle := identity.Metadata[SubjectKindMetadataKey] == SubjectKindUserHandle
	username := identity.Subject
	if byHandle {
		username = identity.Metadata["username"]
		if username == "" {
			return &errs.Message{Msg: "user-handle token carries no username"}
		}
	} else if claimed := identity.Metadata["username"]; claimed != "" && claimed != identity.Subject {
		return &errs.Message{Msg: "username claim does not match the token subject"}
	}
	lookupCtx, cancel := context.WithTimeout(qrdbsdk.ContextWithTenant(ctx, tenantID), userRecordLookupTimeout)
	defer cancel()
	rec, err := users.LookupUserRecord(lookupCtx, tenantID, username)
	if err != nil {
		return &errs.Wrapped{Msg: "resolve user record", Err: err}
	}
	if rec == nil {
		return nil
	}
	if byHandle {
		uid, ok := decodeWebAuthnHandle(identity.Subject)
		if !ok || uid != rec.ID {
			return &errs.Message{Msg: "user record does not belong to the token subject"}
		}
	} else if rec.Username != identity.Subject {
		return &errs.Message{Msg: "user record does not belong to the token subject"}
	}
	if !rec.Active {
		return &errs.Message{Msg: "user account is not active"}
	}
	identity.TenantID = rec.TenantID
	identity.Roles = append([]string(nil), rec.RoleIDs...)
	return nil
}

// BindUserRecords wraps base so each identity it authenticates holds only
// the roles of its go-qrdb user record; users is called per request.
func BindUserRecords(base Authenticator, users func() UserRecordLookup) Authenticator {
	return &userRecordBinder{base: base, users: users}
}

type userRecordBinder struct {
	base  Authenticator
	users func() UserRecordLookup
}

func (b *userRecordBinder) bind(ctx context.Context, id *Identity) (*Identity, error) {
	bound := *id
	if id.Metadata != nil {
		bound.Metadata = make(map[string]string, len(id.Metadata))
		for k, v := range id.Metadata {
			bound.Metadata[k] = v
		}
	}
	if err := bindToUserRecord(ctx, b.users(), &bound); err != nil {
		return nil, err
	}
	return &bound, nil
}

// AuthenticateHTTP authenticates with base and binds the identity's roles.
func (b *userRecordBinder) AuthenticateHTTP(r *http.Request) (*Identity, error) {
	id, err := b.base.AuthenticateHTTP(r)
	if err != nil {
		return nil, err
	}
	return b.bind(r.Context(), id)
}

// AuthenticateGRPC authenticates with base and binds the identity's roles.
func (b *userRecordBinder) AuthenticateGRPC(ctx context.Context, md metadata.MD) (*Identity, error) {
	id, err := b.base.AuthenticateGRPC(ctx, md)
	if err != nil {
		return nil, err
	}
	return b.bind(ctx, id)
}

// Name names the wrapped authenticator.
func (b *userRecordBinder) Name() string { return b.base.Name() }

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
