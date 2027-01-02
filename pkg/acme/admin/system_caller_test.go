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

package admin

import (
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// callerCtx returns a context carrying a tenant-scoped Admin of tenantID, as
// the authentication middleware publishes it.
func callerCtx(tenantID string) context.Context {
	return withUser(context.Background(), &AuthenticatedUser{
		UserID:   "admin@" + tenantID,
		Username: "admin@" + tenantID,
		TenantID: tenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(tenantID, qrdbsdk.RoleNameAdmin)},
	})
}

// platformCtx returns a context carrying an administrator of the reserved
// system tenant: the platform scope that may address every tenant. A test
// that calls the admin service as the platform binds it explicitly, since a
// context with no identity is refused with auth.ErrUnauthenticated.
func platformCtx() context.Context {
	return callerCtx(qrdbsdk.SystemTenantID)
}
