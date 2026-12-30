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

package xkms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// requireUnauthenticated asserts err is the binding's refusal of a context
// with no identity: auth.ErrUnauthenticated, never a binding refusal that a
// transport would answer as not found.
func requireUnauthenticated(t *testing.T, err error, msg string) {
	t.Helper()
	require.ErrorIs(t, err, auth.ErrUnauthenticated, msg)
	var bindErr *TenantBindingError
	assert.False(t, errors.As(err, &bindErr), msg)
}

// TestTenantBinding_NoIdentityFailsClosed is #2664: a context that reaches
// the service with no identity is a wiring bug, not a platform caller. Every
// binding check refuses it with auth.ErrUnauthenticated, for a named tenant
// and for the empty (system) target alike.
func TestTenantBinding_NoIdentityFailsClosed(t *testing.T) {
	for _, target := range []string{"acme", ""} {
		_, err := ownTenant(context.Background(), "op", target)
		requireUnauthenticated(t, err, "ownTenant "+target)

		requireUnauthenticated(t, admitTenantRecord(context.Background(), "op", target),
			"admitTenantRecord "+target)

		requireUnauthenticated(t, requirePlatformScope(context.Background(), "op", target),
			"requirePlatformScope "+target)
	}
	requireUnauthenticated(t, RefuseLegacyTenant(context.Background(), "op", "acme"),
		"RefuseLegacyTenant acme")

	var nilCtx context.Context
	_, err := ownTenant(nilCtx, "op", "")
	requireUnauthenticated(t, err, "ownTenant nil context")
	requireUnauthenticated(t, requirePlatformScope(nilCtx, "op", "acme"), "requirePlatformScope nil context")
}

// TestTenantBinding_IdentityScopeUnchanged proves the fail-closed check
// leaves bound callers as they were: a system-tenant identity holds platform
// scope and may address any tenant's record, a tenant-scoped identity only
// its own.
func TestTenantBinding_IdentityScopeUnchanged(t *testing.T) {
	require.NoError(t, requirePlatformScope(systemCtx(), "op", "acme"))
	require.NoError(t, admitTenantRecord(systemCtx(), "op", "acme"))
	require.NoError(t, admitTenantRecord(systemCtx(), "op", ""))

	requireBindingRefusal(t, requirePlatformScope(tenantCtx("acme"), "op", "acme"), "tenant platform scope")
	require.NoError(t, admitTenantRecord(tenantCtx("acme"), "op", "acme"))
	requireBindingRefusal(t, admitTenantRecord(tenantCtx("acme"), "op", "globex"), "tenant foreign record")
	requireBindingRefusal(t, admitTenantRecord(tenantCtx("acme"), "op", ""), "tenant system record")

	got, err := ownTenant(tenantCtx("acme"), "op", "")
	require.NoError(t, err)
	assert.Equal(t, "acme", got)
	got, err = ownTenant(systemCtx(), "op", "")
	require.NoError(t, err)
	assert.Empty(t, got)
}

// TestTenantTPMService_RefusesWithoutPlatformScope proves the policy-service
// resolver itself fails closed: a context with no identity and a tenant caller
// are both given the binding's refusal and no policy service, while the system
// caller gets the service.
func TestTenantTPMService_RefusesWithoutPlatformScope(t *testing.T) {
	svc, _, _ := newTPMPolicyService(t)

	got, err := svc.tenantTPMService(context.Background(), "get tenant tpm mode", "acme")
	requireBindingRefusal(t, err, "no identity")
	assert.Nil(t, got)

	got, err = svc.tenantTPMService(tenantCtx("acme"), "get tenant tpm mode", "acme")
	requireBindingRefusal(t, err, "tenant caller")
	assert.Nil(t, got)

	got, err = svc.tenantTPMService(systemCtx(), "get tenant tpm mode", "")
	require.ErrorIs(t, err, ErrTenantIDRequired)
	assert.Nil(t, got)

	got, err = svc.tenantTPMService(systemCtx(), "get tenant tpm mode", "acme")
	require.NoError(t, err)
	assert.NotNil(t, got)
}

// TestTenantTPMVerbs_NoIdentityNeverReachesThePolicyService proves the
// system-scope tenant TPM verbs refuse a context with no identity with
// auth.ErrUnauthenticated before the policy service is consulted: the mode
// is left unchanged.
func TestTenantTPMVerbs_NoIdentityNeverReachesThePolicyService(t *testing.T) {
	svc, policies, _ := newTPMPolicyService(t)
	ctx := context.Background()

	before, err := policies.Mode(systemCtx(), "acme")
	require.NoError(t, err)

	_, err = svc.GetTenantTPMMode(ctx, "acme")
	requireUnauthenticated(t, err, "GetTenantTPMMode")
	_, err = svc.SetTenantTPMMode(ctx, &transport.SetTenantTPMModeRequest{TenantID: "acme", Mode: "vtpm"})
	requireUnauthenticated(t, err, "SetTenantTPMMode")
	_, err = svc.TenantVTPMStatus(ctx, "acme")
	requireUnauthenticated(t, err, "TenantVTPMStatus")
	_, err = svc.TenantVTPMStart(ctx, "acme")
	requireUnauthenticated(t, err, "TenantVTPMStart")
	_, err = svc.TenantVTPMStop(ctx, "acme")
	requireUnauthenticated(t, err, "TenantVTPMStop")

	after, err := policies.Mode(systemCtx(), "acme")
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused caller must not change the tenant's mode")

	// Without a policy service the refusal is still the authentication
	// error, never ErrNotConfigured: the service is not consulted.
	bare := &XKMSService{}
	_, err = bare.GetTenantTPMMode(ctx, "acme")
	requireUnauthenticated(t, err, "GetTenantTPMMode unconfigured")
	assert.NotErrorIs(t, err, ErrNotConfigured)

	// A system-tenant identity still reaches the service.
	got, err := svc.GetTenantTPMMode(systemCtx(), "acme")
	require.NoError(t, err)
	assert.Equal(t, "acme", got.TenantID)
}
