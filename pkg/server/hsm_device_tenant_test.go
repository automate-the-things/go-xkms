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

package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// The device node's administrator is the system tenant's. go-qrdb holds
// every caller, the system tenant included, to its own tenant's users
// (tenant.EffectiveTenant), so creating a user in a second tenant over the
// device's service API is the caller's refusal: 403, never a 500 that
// tells the host to retry. The tenant itself is created: barrier
// registry on (strategy none), as POST /api/v1/tenants/ needs.
func TestHSMDeviceNode_AdminCannotCreateUserInAnotherTenant(t *testing.T) {
	node := startHSMDeviceNode(t, func(cfg *config.Config) {
		cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	})

	status, body, err := node.call(&node.peer, http.MethodPost, "/api/v1/tenants/",
		map[string]any{"id": "tenant-b", "name": "Tenant B",
			"admin_username": testutil.FirstBootTenantAdmin, "admin_key_fingerprint": testutil.FirstAdminKeyFingerprint()})
	require.NoError(t, err)
	require.Equalf(t, http.StatusCreated, status, "create the second tenant: %s", body)

	status, body, err = node.call(&node.peer, http.MethodPost, "/api/v1/users/",
		map[string]any{"username": "device-b", "without_email_login_key": true, "role": "admin", "tenant_id": "tenant-b"})
	require.NoError(t, err)
	assert.Equalf(t, http.StatusForbidden, status,
		"the system administrator must be refused a user in another tenant: %s", body)

	status, body, err = node.call(&node.peer, http.MethodPost, "/api/v1/users/",
		map[string]any{"username": "device-a2", "without_email_login_key": true, "role": "admin"})
	require.NoError(t, err)
	assert.Equalf(t, http.StatusCreated, status, "a user in the administrator's own tenant: %s", body)
}
