// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// ErrRoleNotResolved is the cause of a *RoleResolutionError when the role
// store answers NewRoleNameResolver's by-name lookup with neither a role nor
// an error, or with a role that has no identifier.
var ErrRoleNotResolved = errors.New("auth: role store returned no role and no error")

// RoleResolutionError reports that the qrdb role store, asked through
// NewRoleNameResolver, could not say which identifier the named system role
// is persisted under in the tenant. qrdbsdk.HoldsSystemRole returns it
// unchanged; the caller must treat it as "membership unknown" and fail
// closed, never as "not a member".
type RoleResolutionError struct {
	TenantID string
	Role     string
	Err      error
}

// Error implements the error interface.
func (e *RoleResolutionError) Error() string {
	return "auth: resolve system role " + e.Role + " in tenant " + e.TenantID + ": " + e.Err.Error()
}

// Unwrap exposes the role store failure for errors.Is/As.
func (e *RoleResolutionError) Unwrap() error {
	return e.Err
}

// NewRoleNameResolver adapts the node's qrdb role client to the
// qrdbsdk.RoleNameResolver that go-qrdb's qrdbsdk.HoldsSystemRole takes.
//
// It is the name lookup only. The membership decision (matching the
// identity's role identifiers against the persisted ID, an unknown role
// granting nothing, an empty tenant meaning the system tenant) is go-qrdb's
// qrdbsdk.HoldsSystemRole, so a role NAME on an identity confers nothing
// (go-xkms#1074).
//
// A nil role client yields a nil resolver, never a typed nil in the
// interface, so qrdbsdk.HoldsSystemRole answers
// *qrdbsdk.RoleResolverRequiredError and the caller fails closed.
func NewRoleNameResolver(roles qrdbtransport.RoleClient) qrdbsdk.RoleNameResolver {
	if roles == nil {
		return nil
	}
	return roleNameResolver{roles: roles}
}

// roleNameResolver answers qrdbsdk.RoleNameResolver from a qrdb role client.
type roleNameResolver struct {
	roles qrdbtransport.RoleClient
}

// GetRoleByName resolves the role named name in tenantID. The role store
// scopes reads to the context tenant, so the lookup runs under tenantID: the
// role being resolved is the one granted in that tenant, not in whatever
// tenant the request targets. A *qrdbsdk.RoleNotFoundError is returned
// unchanged (go-qrdb answers "not a member"); any other failure, and a store
// that answers no role or a role with no identifier, is a
// *RoleResolutionError.
func (r roleNameResolver) GetRoleByName(ctx context.Context, tenantID, name string) (*qrdbsdk.Role, error) {
	found, err := r.roles.GetRoleByName(qrdbsdk.ContextWithTenant(ctx, tenantID), &qrdbtransport.GetRoleByNameRequest{TenantID: tenantID, Name: name})
	if err != nil {
		var notFound *qrdbsdk.RoleNotFoundError
		if errors.As(err, &notFound) {
			return nil, err
		}
		return nil, &RoleResolutionError{TenantID: tenantID, Role: name, Err: err}
	}
	if found == nil || found.ID == "" {
		return nil, &RoleResolutionError{TenantID: tenantID, Role: name, Err: ErrRoleNotResolved}
	}
	return &qrdbsdk.Role{ID: found.ID, Name: found.Name, TenantID: tenantID}, nil
}
