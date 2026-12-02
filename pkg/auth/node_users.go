// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	// The go-qrdb SDK does not export the user service's activation and
	// lifecycle errors yet; internal/buildgates allow-lists this import.
	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// NodeUserSource is the embedded go-qrdb node's user-service accessor
// (*node.Node satisfies it). The service is read at each call: a node
// publishes it only once it has completed boot, which a sealed node does
// after it is unsealed.
type NodeUserSource interface {
	UserService() qrdbsdk.UserServicer
}

// ErrNodeUsersNotServing is returned while the node has not published its
// user service yet (still booting or sealed).
var ErrNodeUsersNotServing = errors.New("auth: qrdb node user service not serving")

// ErrNodeUsersNoCertActivator is returned by ActivateWithCertBinding when
// the node's user service lacks qrdb's conditional first-credential
// activation (qrdbuser.CertActivator). It wraps
// qrdbuser.ErrActivationUnsupported.
var ErrNodeUsersNoCertActivator = fmt.Errorf("auth: qrdb node user service cannot activate with a certificate binding: %w", errActivationUnsupported)

// errActivationUnsupported is go-qrdb's refusal of an activation its user service cannot perform.
var errActivationUnsupported = qrdbuser.ErrActivationUnsupported

// accountNotPendingError is go-qrdb's refusal to activate an account that is not pending.
type accountNotPendingError = qrdbuser.AccountNotPendingError

// AccountNotPendingError is qrdb's refusal of a conditional activation of an
// account that is no longer pending: ActivatePendingUser and
// ActivateWithCertBinding return it, and callers match it with errors.As.
type AccountNotPendingError = qrdbuser.AccountNotPendingError

// NodeUserClient looks users up through the embedded node's user service,
// the path pkg/server's nodeCertUsers already resolves mTLS certificates
// through. It serves the public (unauthenticated) routes -- WebAuthn
// ceremonies, invite redemption and the refresh re-check -- whose request
// context carries no qrdb credentials, so the datastore client's user calls
// answer "qrdb/auth: unauthenticated" there (ruling 973). The user a call
// acts on comes from server-side state (the ceremony's login key, the invite
// record, the validated refresh token), never from a caller-chosen id.
//
// It speaks the transport shapes of qrdbtransport.UserClient for the
// methods those routes call. A returned User carries the scalar fields,
// role ids, auth methods and attributes; cert and role bindings and factor
// metadata are not carried.
type NodeUserClient struct {
	node NodeUserSource
}

// NewNodeUserClient returns a NodeUserClient over node.
func NewNodeUserClient(node NodeUserSource) *NodeUserClient {
	return &NodeUserClient{node: node}
}

// TenantNodeUsers is a NodeUserClient fixed to one tenant: its by-id
// methods take no tenant and run in the one it was built with. The WebAuthn
// user store uses it with its configured scope (webauthn.QRDBUsers).
type TenantNodeUsers struct {
	client   *NodeUserClient
	tenantID string
}

// InTenant returns the view of c fixed to tenantID, which callers take from
// server-side configuration. An empty tenantID makes every by-id call fail
// with ErrNodeUsersNoTenant.
func (c *NodeUserClient) InTenant(tenantID string) *TenantNodeUsers {
	return &TenantNodeUsers{client: c, tenantID: tenantID}
}

// GetUser retrieves a user by id in the view's tenant.
func (u *TenantNodeUsers) GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
	return u.client.GetUser(ctx, u.tenantID, id)
}

// GetUserByEmail retrieves a user by tenant-scoped email login key.
func (u *TenantNodeUsers) GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbtransport.User, error) {
	return u.client.GetUserByEmail(ctx, tenantID, email)
}

// GetUserByUsername retrieves a user by tenant-scoped username.
func (u *TenantNodeUsers) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbtransport.User, error) {
	return u.client.GetUserByUsername(ctx, tenantID, username)
}

// CreateUser creates a passwordless user in the request's tenant.
func (u *TenantNodeUsers) CreateUser(ctx context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	return u.client.CreateUser(ctx, req)
}

// UpdateUser applies a partial update in the view's tenant.
func (u *TenantNodeUsers) UpdateUser(ctx context.Context, req *qrdbtransport.UpdateUserRequest) (*qrdbtransport.User, error) {
	return u.client.UpdateUser(ctx, u.tenantID, req)
}

// DeleteUser removes a non-system user in the view's tenant.
func (u *TenantNodeUsers) DeleteUser(ctx context.Context, id uint64) error {
	return u.client.DeleteUser(ctx, u.tenantID, id)
}

func (c *NodeUserClient) service() (qrdbsdk.UserServicer, error) {
	if c == nil || c.node == nil {
		return nil, ErrNodeUsersNotServing
	}
	users := c.node.UserService()
	if users == nil {
		return nil, ErrNodeUsersNotServing
	}
	return users, nil
}

// ErrNodeUsersNoTenant is returned by the by-id methods when they are
// given no tenant: the node's routing user service would otherwise act on
// whatever tenant ctx carries, or default to the system tenant.
var ErrNodeUsersNoTenant = errors.New("auth: node user by-id call has no tenant")

// tenantService returns the node's user service and ctx with tenantID
// bound, refusing an empty tenantID before the service is reached.
func (c *NodeUserClient) tenantService(ctx context.Context, tenantID string) (qrdbsdk.UserServicer, context.Context, error) {
	if tenantID == "" {
		return nil, ctx, ErrNodeUsersNoTenant
	}
	users, err := c.service()
	if err != nil {
		return nil, ctx, err
	}
	return users, bindTenant(ctx, tenantID), nil
}

// GetUser retrieves a user by id within tenantID. Callers take tenantID
// from server-side state, never from the request.
func (c *NodeUserClient) GetUser(ctx context.Context, tenantID string, id uint64) (*qrdbtransport.User, error) {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return nodeUser(users.GetUser(ctx, id))
}

// GetUserByUsername retrieves a user by tenant-scoped username.
func (c *NodeUserClient) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbtransport.User, error) {
	users, err := c.service()
	if err != nil {
		return nil, err
	}
	return nodeUser(users.GetUserByUsername(bindTenant(ctx, tenantID), tenantID, username))
}

// bindTenant binds tenantID on ctx for the node's routing user service,
// which acts on the caller's tenant and, on the anonymous public routes,
// would otherwise default to the system tenant. Callers pass a tenant from
// server-side state (the validated refresh token's claims, the invite
// record, the configured WebAuthn scope), never a caller-chosen one. An
// empty tenantID leaves ctx unchanged.
func bindTenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return qrdbsdk.ContextWithTenant(ctx, tenantID)
}

// GetUserByEmail retrieves a user by tenant-scoped email login key.
func (c *NodeUserClient) GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbtransport.User, error) {
	users, err := c.service()
	if err != nil {
		return nil, err
	}
	return nodeUser(users.GetUserByEmail(bindTenant(ctx, tenantID), tenantID, email))
}

// CreateUser creates a passwordless user.
func (c *NodeUserClient) CreateUser(ctx context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	users, err := c.service()
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("auth: nil create user request")
	}
	// The routing user service creates only in the caller's tenant: bind
	// the request's tenant, which callers take from server-side state.
	return nodeUser(users.CreateUser(bindTenant(ctx, req.TenantID), &qrdbsdk.CreateUserRequest{
		Username:             req.Username,
		Email:                req.Email,
		WithoutEmailLoginKey: req.WithoutEmailLoginKey,
		Name:                 req.Name,
		TenantID:             req.TenantID,
		RoleIDs:              req.RoleIDs,
		Pending:              req.Pending,
		Lifecycle:            qrdbsdk.Lifecycle(req.Lifecycle),
		AuthMethods:          req.AuthMethods,
	}))
}

// UpdateUser applies a partial update. Role bindings are not carried: no
// public route changes them.
func (c *NodeUserClient) UpdateUser(ctx context.Context, tenantID string, req *qrdbtransport.UpdateUserRequest) (*qrdbtransport.User, error) {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if req == nil {
		return nil, errors.New("auth: nil update user request")
	}
	if len(req.RoleBindings) > 0 {
		return nil, errors.New("auth: node user client does not update role bindings")
	}
	upd := &qrdbsdk.UpdateUserRequest{
		ID:          req.ID,
		Username:    req.Username,
		Email:       req.Email,
		Name:        req.Name,
		RoleIDs:     req.RoleIDs,
		Attributes:  req.Attributes,
		Lifecycle:   qrdbsdk.Lifecycle(req.Lifecycle),
		AuthMethods: req.AuthMethods,
	}
	if req.LastAuth != "" {
		at, pErr := time.Parse(time.RFC3339Nano, req.LastAuth)
		if pErr != nil {
			return nil, pErr
		}
		upd.LastAuth = &at
	}
	return nodeUser(users.UpdateUser(ctx, upd))
}

// DeleteUser removes a non-system user.
func (c *NodeUserClient) DeleteUser(ctx context.Context, tenantID string, id uint64) error {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return err
	}
	return users.DeleteUser(ctx, id)
}

// AddCertBinding binds a certificate thumbprint to the user.
func (c *NodeUserClient) AddCertBinding(ctx context.Context, tenantID string, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return nodeUser(users.AddCertBinding(ctx, userID, thumbprint, notAfterUnix))
}

// nodeUser converts the node's user record to the transport shape.
func nodeUser(u *qrdbsdk.User, err error) (*qrdbtransport.User, error) {
	if err != nil {
		return nil, err
	}
	if u == nil {
		return nil, errors.New("auth: node user service returned no user")
	}
	out := &qrdbtransport.User{
		ID:          u.ID,
		Username:    u.Username,
		Email:       u.Email,
		Name:        u.Name,
		TenantID:    u.TenantID,
		RoleIDs:     u.RoleIDs,
		System:      u.System,
		Lifecycle:   string(u.Lifecycle),
		AuthMethods: u.AuthMethods,
		Attributes:  u.Attributes,
		CreatedAt:   u.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:   u.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	if u.LastAuth != nil {
		out.LastAuth = u.LastAuth.UTC().Format(time.RFC3339Nano)
	}
	return out, nil
}

// ActivatePendingUser moves a pending account to active in one conditional
// write. The node judges the account it commits over with requirePending,
// so an account that left pending after the caller's check (an
// administrator's disable, for one) is refused with
// *qrdbuser.AccountNotPendingError and nothing is written: an invitation
// can never reinstate an account that is no longer pending.
func (c *NodeUserClient) ActivatePendingUser(ctx context.Context, tenantID string, userID uint64) (*qrdbtransport.User, error) {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return nodeUser(users.UpdateUser(ctx, &qrdbsdk.UpdateUserRequest{
		ID:        userID,
		Lifecycle: qrdbsdk.LifecycleActive,
		Guard:     requirePending,
	}))
}

// requirePending is ActivatePendingUser's UpdateUserRequest.Guard: it
// refuses an update over any committed record that is not pending.
func requirePending(prior, _ *qrdbsdk.User) error {
	if prior == nil {
		return errors.New("auth: activation guard saw no committed account")
	}
	if prior.Lifecycle != qrdbsdk.LifecyclePending {
		return &accountNotPendingError{ID: prior.ID, Lifecycle: prior.Lifecycle}
	}
	return nil
}

// ActivateWithCertBinding binds a certificate thumbprint to a pending
// account holding no binding and activates it, in qrdb's single
// conditional commit (qrdbuser.CertActivator). A node whose user service
// lacks it is refused with ErrNodeUsersNoCertActivator: the binding and
// the activation are never written apart.
func (c *NodeUserClient) ActivateWithCertBinding(ctx context.Context, tenantID string, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	users, ctx, err := c.tenantService(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	activator, ok := users.(qrdbuser.CertActivator)
	if !ok {
		return nil, ErrNodeUsersNoCertActivator
	}
	return nodeUser(activator.ActivateWithCertBinding(ctx, userID, thumbprint, notAfterUnix))
}
