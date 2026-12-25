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

package xkms_test

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
)

// oneGrantRBAC is a go-qrdb RBAC client that grants one permission to one
// tenant and records every decision it is asked for. Only Authorize is
// reached; every other method panics on the nil embedded client.
type oneGrantRBAC struct {
	qrdbtransport.RBACClient
	tenant, permission string
	asked              []string
}

func (r *oneGrantRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	permission := resource + ":" + action
	r.asked = append(r.asked, id.TenantID+" "+permission)
	if id.TenantID == r.tenant && permission == r.permission {
		return nil
	}
	return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action, Subject: id.Subject}
}

func callerOf(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "operator", TenantID: tenant})
}

func newAuthorizedService(t *testing.T, rbac qrdbtransport.RBACClient) *xkms.XKMSService {
	t.Helper()
	be := newCloseCountingBackend(t)
	t.Cleanup(func() { _ = be.ServiceBackend.Close() })
	svc, err := xkms.NewXKMSService(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"own": be},
		DefaultBackend: "own",
	})
	require.NoError(t, err)
	svc.SetAuthorizer(xkms.NewServiceAuthorizer(rbac))
	return svc
}

// TestNewServiceAuthorizer_DecidesEachRequest proves the RBAC client given to
// NewServiceAuthorizer decides the requests of the service it is set on: the
// granted tenant passes the check, and another tenant, another permission and
// a caller with no identity are refused.
func TestNewServiceAuthorizer_DecidesEachRequest(t *testing.T) {
	rbac := &oneGrantRBAC{tenant: "acme", permission: "crypto_policy:get"}
	svc := newAuthorizedService(t, rbac)
	req := &xkms.CryptoPolicyRequest{Scope: "operator"}
	var denied *qrdbsdk.PermissionDeniedError

	// The service has no policy store, so a request that passes the check
	// fails later, and not with a refusal.
	_, err := svc.CryptoPolicyGet(callerOf("acme"), req)
	require.Error(t, err)
	require.NotErrorAs(t, err, &denied, "the granted tenant passes the check")
	require.NoError(t, svc.AuthorizeCaller(callerOf("acme"), "crypto_policy", "get"))

	_, err = svc.CryptoPolicyGet(callerOf("globex"), req)
	require.ErrorAs(t, err, &denied, "another tenant is refused")
	require.ErrorAs(t, svc.AuthorizeCaller(callerOf("acme"), "crypto_policy", "update"), &denied, "another permission is refused")

	require.Equal(t, []string{
		"acme crypto_policy:get",
		"acme crypto_policy:get",
		"globex crypto_policy:get",
		"acme crypto_policy:update",
	}, rbac.asked, "every request is decided by the client, for the caller's own tenant")

	_, err = svc.CryptoPolicyGet(context.Background(), req)
	require.EqualError(t, err, "authentication required", "a caller with no identity is refused")
	require.Len(t, rbac.asked, 4, "the client is not asked about a caller with no identity")
}

// TestNewServiceAuthorizer_NilClientDisablesAuthorization proves the
// documented meaning of a nil client: the authorizer reports itself disabled,
// so an embedder can tell that every request is allowed.
func TestNewServiceAuthorizer_NilClientDisablesAuthorization(t *testing.T) {
	require.False(t, xkms.NewServiceAuthorizer(nil).Enabled())
	require.True(t, xkms.NewServiceAuthorizer(&oneGrantRBAC{}).Enabled())

	svc := newAuthorizedService(t, nil)
	require.Nil(t, svc.EnabledAuthorizer())
	require.NoError(t, svc.AuthorizeCaller(callerOf("globex"), "crypto_policy", "get"))
}
