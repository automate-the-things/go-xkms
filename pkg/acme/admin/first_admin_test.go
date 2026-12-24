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

package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testAdminUsername names the first admin of the tenants these tests create.
const testAdminUsername = "tenant-admin"

// testAdminKeyFingerprint is the key fingerprint of the tenants' first admin,
// computed at test time.
func testAdminKeyFingerprint() string {
	sum := sha256.Sum256([]byte(testAdminUsername))
	return hex.EncodeToString(sum[:])
}

// TestCreateTenant_RefusesWithoutFirstAdmin proves a create naming no first
// admin, or one without a key fingerprint, is refused with the typed error
// before go-qrdb is asked.
func TestCreateTenant_RefusesWithoutFirstAdmin(t *testing.T) {
	for name, tc := range map[string]struct {
		req   CreateTenantRequest
		field string
	}{
		"no admin":       {req: CreateTenantRequest{ID: "acme", Name: "Acme"}, field: "admin_username"},
		"no fingerprint": {req: CreateTenantRequest{ID: "acme", Name: "Acme", AdminUsername: testAdminUsername}, field: "admin_key_fingerprint"},
	} {
		t.Run(name, func(t *testing.T) {
			svc := mustTenantAwareAdminService(t, nil, nil, nil, slog.Default(), "1.0.0")
			fake := newFakeTenantServicer()
			svc.SetTenantService(fake)
			_, err := svc.CreateTenant(context.Background(), tc.req)
			var faErr *FirstAdminRequiredError
			require.ErrorAs(t, err, &faErr)
			assert.Equal(t, tc.field, faErr.Field)
			assert.Empty(t, fake.tenants, "no tenant is created")
		})
	}
}
