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

package xkms

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// newFirstAdminTestService is newBindingTestService with a node user service
// the first admin of each new tenant is created through.
func newFirstAdminTestService(t *testing.T) (*XKMSService, *testutil.FirstAdminUsers) {
	t.Helper()
	svc := newBindingTestService(t)
	admins := testutil.NewFirstAdminUsers()
	svc.SetFirstAdminUsers(func() FirstAdminUserService { return admins })
	return svc, admins
}

func createReq(id string) *transport.CreateTenantRequest {
	return &transport.CreateTenantRequest{ID: id, Name: id, IsolationType: transport.TenantIsolationType("prefix")}
}

// TestCreateTenantWithAdmin_BindsTheFirstAdmin checks the new tenant's admin
// is created in that tenant with its Admin role and the named key bound.
func TestCreateTenantWithAdmin_BindsTheFirstAdmin(t *testing.T) {
	svc, admins := newFirstAdminTestService(t)
	admin := TenantFirstAdmin{Username: "alice", KeyFingerprint: testutil.FirstAdminKeyFingerprint()}

	detail, err := svc.CreateTenantWithAdmin(systemCtx(), createReq("tenant-c"), admin, nil)
	require.NoError(t, err)
	require.Equal(t, "tenant-c", detail.Tenant.ID)

	u, thumbprint, ok := admins.Admin("tenant-c", "alice")
	require.True(t, ok, "the first admin is created in the new tenant")
	assert.Equal(t, []string{qrdbsdk.SystemRoleID("tenant-c", qrdbsdk.RoleNameAdmin)}, u.RoleIDs,
		"the first admin holds the tenant's built-in Admin role, the one go-qrdb's bootstrap gives its admin")
	block, _ := pem.Decode([]byte(testutil.FirstAdminCertPEM()))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, qrdbsdk.ComputeSPKIThumbprint(cert), thumbprint,
		"the hex key fingerprint is bound as go-qrdb's SPKI thumbprint of the same key")
}

// TestCreateTenantWithAdmin_RefusesWithoutAdmin checks a create naming no
// admin username or no key fingerprint is refused with the typed error, and
// no tenant or user is left behind.
func TestCreateTenantWithAdmin_RefusesWithoutAdmin(t *testing.T) {
	for name, tc := range map[string]struct {
		admin   TenantFirstAdmin
		missing string
	}{
		"no username":           {TenantFirstAdmin{KeyFingerprint: testutil.FirstAdminKeyFingerprint()}, "username"},
		"no fingerprint":        {TenantFirstAdmin{Username: "alice"}, "key fingerprint"},
		"blank username":        {TenantFirstAdmin{Username: "  ", KeyFingerprint: testutil.FirstAdminKeyFingerprint()}, "username"},
		"fingerprint not hex":   {TenantFirstAdmin{Username: "alice", KeyFingerprint: strings.Repeat("z", 64)}, firstAdminFingerprintForm},
		"fingerprint too short": {TenantFirstAdmin{Username: "alice", KeyFingerprint: testutil.FirstAdminKeyFingerprint()[:62]}, firstAdminFingerprintForm},
		"fingerprint base64url": {TenantFirstAdmin{Username: "alice", KeyFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, firstAdminFingerprintForm},
	} {
		t.Run(name, func(t *testing.T) {
			svc, admins := newFirstAdminTestService(t)

			_, err := svc.CreateTenantWithAdmin(systemCtx(), createReq("tenant-c"), tc.admin, nil)
			var faErr *FirstAdminRequiredError
			require.ErrorAs(t, err, &faErr)
			assert.Equal(t, tc.missing, faErr.Missing)
			assert.Equal(t, "tenant-c", faErr.TenantID)

			_, getErr := svc.GetTenant(systemCtx(), "tenant-c")
			assert.Error(t, getErr, "the refused create leaves no tenant")
			assert.Zero(t, admins.Count())
		})
	}
}

// TestCreateTenantWithAdmin_BindFailureUndoesCreate checks a key binding that
// fails removes the admin user it created and undoes the tenant create.
func TestCreateTenantWithAdmin_BindFailureUndoesCreate(t *testing.T) {
	svc, admins := newFirstAdminTestService(t)
	bindErr := errors.New("bind refused")
	admins.BindErr = bindErr
	admin := TenantFirstAdmin{Username: "alice", KeyFingerprint: testutil.FirstAdminKeyFingerprint()}

	_, err := svc.CreateTenantWithAdmin(systemCtx(), createReq("tenant-c"), admin, nil)
	require.ErrorIs(t, err, bindErr)

	_, getErr := svc.GetTenant(systemCtx(), "tenant-c")
	assert.Error(t, getErr, "the undone create leaves no tenant")
	assert.Zero(t, admins.Count(), "the admin user created before the failed binding is removed")
}

// TestCreateTenantWithAdmin_NodeNotServingRefuses checks a node that has not
// published its user service refuses the create rather than leaving a tenant
// with no admin.
func TestCreateTenantWithAdmin_NodeNotServingRefuses(t *testing.T) {
	svc := newBindingTestService(t)
	svc.SetFirstAdminUsers(func() FirstAdminUserService { return nil })
	admin := TenantFirstAdmin{Username: "alice", KeyFingerprint: testutil.FirstAdminKeyFingerprint()}

	_, err := svc.CreateTenantWithAdmin(systemCtx(), createReq("tenant-c"), admin, nil)
	require.ErrorIs(t, err, ErrNotConfigured)

	_, getErr := svc.GetTenant(systemCtx(), "tenant-c")
	assert.Error(t, getErr, "the refused create leaves no tenant")
}
