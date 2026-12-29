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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// ErrNodeUsersNotServing is returned while the embedded node has not yet
// published its user service (a sealed node publishes it once unsealed).
var ErrNodeUsersNotServing = errors.New("auth: node user service not serving")

// ErrInvitationNotPending is returned when an invitation activation commits
// over a user that is no longer pending: another activation of the same
// invitation won, and this one changes nothing.
var ErrInvitationNotPending = errors.New("auth: invitation is no longer pending")

// ErrNodeCannotActivate is returned when the node user service lacks the
// activation verb a ceremony needs. Activation then fails closed: it never
// falls back to the authorized client.
var ErrNodeCannotActivate = errors.New("auth: node user service cannot activate pending accounts")

// CeremonyUserService is the slice of the embedded node's user service the
// login and invitation ceremonies read and update accounts through.
type CeremonyUserService interface {
	GetUser(ctx context.Context, id uint64) (*qrdbsdk.User, error)
	GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbsdk.User, error)
	GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbsdk.User, error)
	UpdateUser(ctx context.Context, req *qrdbsdk.UpdateUserRequest) (*qrdbsdk.User, error)
	AddCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbsdk.User, error)
}

// CeremonyUsers is a qrdb user client confined to one tenant for the
// unauthenticated passkey and invitation ceremonies. Account reads, the
// display-name update, activation of a pending account and an invitation's
// certificate binding go through the node user service in that tenant only;
// a user of any other tenant reads as not found. Every other verb, and any
// update touching other fields, goes to the authorized client and keeps its
// authorization.
type CeremonyUsers struct {
	tenantID   string
	node       func() CeremonyUserService
	authorized qrdbtransport.UserClient
}

var _ qrdbtransport.UserClient = (*CeremonyUsers)(nil)

// NewCeremonyUsers confines the node user service node returns to tenantID;
// node is read at each call. authorized serves every other verb.
func NewCeremonyUsers(tenantID string, node func() CeremonyUserService, authorized qrdbtransport.UserClient) *CeremonyUsers {
	return &CeremonyUsers{tenantID: tenantID, node: node, authorized: authorized}
}

func (c *CeremonyUsers) service(ctx context.Context) (context.Context, CeremonyUserService, error) {
	var svc CeremonyUserService
	if c.node != nil {
		svc = c.node()
	}
	if svc == nil {
		return ctx, nil, ErrNodeUsersNotServing
	}
	return qrdbsdk.ContextWithTenant(ctx, c.tenantID), svc, nil
}

// confined returns u when it belongs to the tenant, else a not-found error.
func (c *CeremonyUsers) confined(u *qrdbsdk.User, err error, missing error) (*qrdbsdk.User, error) {
	if err != nil {
		return nil, err
	}
	if u == nil || u.TenantID != c.tenantID {
		return nil, missing
	}
	return u, nil
}

func (c *CeremonyUsers) member(ctx context.Context, id uint64) (*qrdbsdk.User, error) {
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	u, err := svc.GetUser(ctx, id)
	return c.confined(u, err, &qrdbtransport.UserNotFoundError{ID: id})
}

// GetUser reads a user of the tenant by ID.
func (c *CeremonyUsers) GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error) {
	u, err := c.member(ctx, id)
	if err != nil {
		return nil, err
	}
	return wireUser(u), nil
}

// GetUserByEmail reads a user of the tenant by email.
func (c *CeremonyUsers) GetUserByEmail(ctx context.Context, tenantID, email string) (*qrdbtransport.User, error) {
	missing := &qrdbtransport.UserNotFoundError{Lookup: "email"}
	if tenantID != c.tenantID {
		return nil, missing
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	found, err := svc.GetUserByEmail(ctx, tenantID, email)
	u, err := c.confined(found, err, missing)
	if err != nil {
		return nil, err
	}
	return wireUser(u), nil
}

// GetUserByUsername reads a user of the tenant by username.
func (c *CeremonyUsers) GetUserByUsername(ctx context.Context, tenantID, username string) (*qrdbtransport.User, error) {
	missing := &qrdbtransport.UserNotFoundError{Lookup: "username"}
	if tenantID != c.tenantID {
		return nil, missing
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	found, err := svc.GetUserByUsername(ctx, tenantID, username)
	u, err := c.confined(found, err, missing)
	if err != nil {
		return nil, err
	}
	return wireUser(u), nil
}

// UpdateUser sets a tenant user's display name or activates its pending
// account; any other change goes to the authorized client.
func (c *CeremonyUsers) UpdateUser(ctx context.Context, req *qrdbtransport.UpdateUserRequest) (*qrdbtransport.User, error) {
	if req == nil || !ceremonyUpdate(req) {
		return c.authorized.UpdateUser(ctx, req)
	}
	u, err := c.member(ctx, req.ID)
	if err != nil {
		return nil, err
	}
	if req.Lifecycle != "" && u.Lifecycle != qrdbsdk.LifecyclePending {
		return c.authorized.UpdateUser(ctx, req)
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	update := &qrdbsdk.UpdateUserRequest{
		ID:        req.ID,
		Name:      req.Name,
		Lifecycle: qrdbsdk.Lifecycle(req.Lifecycle),
	}
	if req.Lifecycle != "" {
		// The pending state was read above; the store commits only over a
		// record that is still pending, so a concurrent or replayed
		// activation of the same invitation fails instead of overwriting.
		update.Guard = func(prior, _ *qrdbsdk.User) error {
			if prior.Lifecycle != qrdbsdk.LifecyclePending {
				return ErrInvitationNotPending
			}
			return nil
		}
	}
	updated, err := svc.UpdateUser(ctx, update)
	if err != nil {
		return nil, err
	}
	return wireUser(updated), nil
}

// ceremonyUpdate reports whether req only sets the display name and/or
// activates the account.
func ceremonyUpdate(req *qrdbtransport.UpdateUserRequest) bool {
	if req.Username != "" || req.Email != "" || len(req.RoleIDs) > 0 || req.AuthMethods != nil ||
		req.LastAuth != "" || req.RoleBindings != nil || req.Attributes != nil {
		return false
	}
	if req.Lifecycle != "" && req.Lifecycle != string(qrdbsdk.LifecycleActive) {
		return false
	}
	return req.Name != "" || req.Lifecycle != ""
}

// AddCertBinding binds an invitation's certificate to a pending tenant user;
// any other binding goes to the authorized client.
func (c *CeremonyUsers) AddCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	u, err := c.member(ctx, userID)
	if err != nil {
		return nil, err
	}
	if u.Lifecycle != qrdbsdk.LifecyclePending {
		return c.authorized.AddCertBinding(ctx, userID, thumbprint, notAfterUnix)
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	bound, err := svc.AddCertBinding(ctx, userID, thumbprint, notAfterUnix)
	if err != nil {
		return nil, err
	}
	return wireUser(bound), nil
}

// CreateUser keeps the authorized client's authorization.
func (c *CeremonyUsers) CreateUser(ctx context.Context, req *qrdbtransport.CreateUserRequest) (*qrdbtransport.User, error) {
	return c.authorized.CreateUser(ctx, req)
}

// GetUserByCertThumbprint keeps the authorized client's authorization.
func (c *CeremonyUsers) GetUserByCertThumbprint(ctx context.Context, thumbprint string) (*qrdbtransport.User, error) {
	return c.authorized.GetUserByCertThumbprint(ctx, thumbprint)
}

// RemoveCertBinding keeps the authorized client's authorization.
func (c *CeremonyUsers) RemoveCertBinding(ctx context.Context, userID uint64, thumbprint string) (*qrdbtransport.User, error) {
	return c.authorized.RemoveCertBinding(ctx, userID, thumbprint)
}

// DeleteUser keeps the authorized client's authorization.
func (c *CeremonyUsers) DeleteUser(ctx context.Context, id uint64) error {
	return c.authorized.DeleteUser(ctx, id)
}

// ListUsers keeps the authorized client's authorization.
func (c *CeremonyUsers) ListUsers(ctx context.Context, req *qrdbtransport.ListUsersRequest) (*qrdbtransport.ListUsersResponse, error) {
	return c.authorized.ListUsers(ctx, req)
}

// EnableUser keeps the authorized client's authorization.
func (c *CeremonyUsers) EnableUser(ctx context.Context, id uint64) error {
	return c.authorized.EnableUser(ctx, id)
}

// pendingActivator is the node user service verb that activates a pending
// account whose credential was established elsewhere (go-qrdb's store and
// its tenant-routed service implement it).
type pendingActivator interface {
	ActivatePending(ctx context.Context, userID uint64) (*qrdbsdk.User, error)
}

// certActivator is the node user service verb that gives a pending account
// its first certificate binding and activates it in one commit.
type certActivator interface {
	ActivateWithCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbsdk.User, error)
}

// pendingMember reads a user of the tenant that is still pending; when
// needNoBinding is set, it must also hold no certificate binding. Any other
// account is refused with *AccountNotPendingError.
func (c *CeremonyUsers) pendingMember(ctx context.Context, id uint64, needNoBinding bool) (*qrdbsdk.User, error) {
	u, err := c.member(ctx, id)
	if err != nil {
		return nil, err
	}
	hasCredential := len(u.CertBindings) > 0
	if u.Lifecycle != qrdbsdk.LifecyclePending || (needNoBinding && hasCredential) {
		return nil, &qrdbtransport.AccountNotPendingError{ID: id, Lifecycle: string(u.Lifecycle), HasCredential: hasCredential}
	}
	return u, nil
}

// ActivatePending activates a pending user of the tenant through the node
// user service, never the authorized client: an invitee holds no
// credential the authorized client would accept. A user of another tenant
// reads as not found; a node service without the verb fails closed with
// ErrNodeCannotActivate.
func (c *CeremonyUsers) ActivatePending(ctx context.Context, userID uint64) (*qrdbtransport.User, error) {
	if _, err := c.pendingMember(ctx, userID, false); err != nil {
		return nil, err
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	activator, ok := svc.(pendingActivator)
	if !ok {
		return nil, ErrNodeCannotActivate
	}
	u, err := activator.ActivatePending(ctx, userID)
	if err != nil {
		return nil, err
	}
	return wireUser(u), nil
}

// ActivateWithCertBinding binds an invitation's certificate to a pending
// user of the tenant holding no binding and activates it, through the node
// user service, never the authorized client. A user of another tenant reads
// as not found; a node service without the verb fails closed with
// ErrNodeCannotActivate.
func (c *CeremonyUsers) ActivateWithCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	if _, err := c.pendingMember(ctx, userID, true); err != nil {
		return nil, err
	}
	ctx, svc, err := c.service(ctx)
	if err != nil {
		return nil, err
	}
	activator, ok := svc.(certActivator)
	if !ok {
		return nil, ErrNodeCannotActivate
	}
	u, err := activator.ActivateWithCertBinding(ctx, userID, thumbprint, notAfterUnix)
	if err != nil {
		return nil, err
	}
	return wireUser(u), nil
}

// DisableUser keeps the authorized client's authorization.
func (c *CeremonyUsers) DisableUser(ctx context.Context, id uint64) error {
	return c.authorized.DisableUser(ctx, id)
}

// SuspendUser keeps the authorized client's authorization.
func (c *CeremonyUsers) SuspendUser(ctx context.Context, id uint64) error {
	return c.authorized.SuspendUser(ctx, id)
}

// UnsuspendUser keeps the authorized client's authorization.
func (c *CeremonyUsers) UnsuspendUser(ctx context.Context, id uint64) error {
	return c.authorized.UnsuspendUser(ctx, id)
}

// wireUser projects a node user onto the client's wire form.
func wireUser(u *qrdbsdk.User) *qrdbtransport.User {
	if u == nil {
		return nil
	}
	out := &qrdbtransport.User{
		ID:           u.ID,
		Username:     u.Username,
		Email:        u.Email,
		Name:         u.Name,
		TenantID:     u.TenantID,
		RoleIDs:      append([]string(nil), u.RoleIDs...),
		System:       u.System,
		Lifecycle:    string(u.Lifecycle),
		AuthMethods:  append([]string(nil), u.AuthMethods...),
		CertBindings: wireCertBindings(u.CertBindings),
		RoleBindings: wireRoleBindings(u.RoleBindings),
	}
	if u.LastAuth != nil {
		out.LastAuth = u.LastAuth.UTC().Format(time.RFC3339)
	}
	if len(u.Attributes) > 0 {
		out.Attributes = make(map[string]string, len(u.Attributes))
		for k, v := range u.Attributes {
			out.Attributes[k] = v
		}
	}
	return out
}

// wireCertBindings projects cert bindings onto the SDK wire type through the
// SDK's re-exported types only (docs/SPEC.md: no go-qrdb/pkg imports): in
// enrolment order and in full, expired ones included; NotAfter is RFC 3339,
// or empty for a binding that does not expire.
func wireCertBindings(bindings []qrdbsdk.CertBinding) []qrdbtransport.CertBinding {
	if len(bindings) == 0 {
		return nil
	}
	out := make([]qrdbtransport.CertBinding, len(bindings))
	for i, b := range bindings {
		out[i] = qrdbtransport.CertBinding{Thumbprint: b.Thumbprint, Kind: b.Kind.String()}
		if !b.NotAfter.IsZero() {
			out[i].NotAfter = b.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	return out
}

// wireRoleBindings projects tenant-scoped role bindings onto the SDK wire
// type.
func wireRoleBindings(bindings []qrdbsdk.RoleBinding) []qrdbtransport.RoleBinding {
	if len(bindings) == 0 {
		return nil
	}
	out := make([]qrdbtransport.RoleBinding, len(bindings))
	for i, b := range bindings {
		out[i] = qrdbtransport.RoleBinding{RoleID: b.RoleID, TenantID: b.TenantID}
	}
	return out
}
