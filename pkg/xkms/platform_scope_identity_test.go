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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// platformVerbs lists every platform-scoped verb of the PIN, PIV, platform
// store, credential and trust-root services, each called on ctx.
func platformVerbs(svc *XKMSService) map[string]func(ctx context.Context) error {
	return map[string]func(ctx context.Context) error{
		"SetSOPIN":         func(ctx context.Context) error { return svc.SetSOPIN(ctx, &transport.SetSOPINRequest{}) },
		"SetUserPIN":       func(ctx context.Context) error { return svc.SetUserPIN(ctx, &transport.SetUserPINRequest{}) },
		"ChangeSOPIN":      func(ctx context.Context) error { return svc.ChangeSOPIN(ctx, &transport.ChangeSOPINRequest{}) },
		"ChangeUserPIN":    func(ctx context.Context) error { return svc.ChangeUserPIN(ctx, &transport.ChangeUserPINRequest{}) },
		"VerifySOPIN":      func(ctx context.Context) error { return svc.VerifySOPIN(ctx, &transport.VerifySOPINRequest{}) },
		"VerifyUserPIN":    func(ctx context.Context) error { return svc.VerifyUserPIN(ctx, &transport.VerifyUserPINRequest{}) },
		"GetLockoutStatus": func(ctx context.Context) error { _, err := svc.GetLockoutStatus(ctx); return err },
		"ResetLockout":     func(ctx context.Context) error { return svc.ResetLockout(ctx, &transport.ResetLockoutRequest{}) },

		"ListPIVSlots": func(ctx context.Context) error {
			_, err := svc.ListPIVSlots(ctx, &transport.ListPIVSlotsRequest{})
			return err
		},
		"GetPIVCertificate": func(ctx context.Context) error {
			_, err := svc.GetPIVCertificate(ctx, &transport.GetPIVCertificateRequest{})
			return err
		},
		"StorePIVCertificate": func(ctx context.Context) error {
			return svc.StorePIVCertificate(ctx, &transport.StorePIVCertificateRequest{})
		},
		"DeletePIVCertificate": func(ctx context.Context) error {
			return svc.DeletePIVCertificate(ctx, &transport.DeletePIVCertificateRequest{})
		},
		"GeneratePIVKey": func(ctx context.Context) error {
			_, err := svc.GeneratePIVKey(ctx, &transport.GeneratePIVKeyRequest{})
			return err
		},
		"ImportPIVCertificate": func(ctx context.Context) error {
			return svc.ImportPIVCertificate(ctx, &transport.StorePIVCertificateRequest{})
		},
		"ExportPIVCertificate": func(ctx context.Context) error {
			_, err := svc.ExportPIVCertificate(ctx, &transport.GetPIVCertificateRequest{})
			return err
		},
		"GeneratePIVCSR": func(ctx context.Context) error {
			_, err := svc.GeneratePIVCSR(ctx, &transport.GeneratePIVCSRRequest{})
			return err
		},

		"SealStorePut": func(ctx context.Context) error { return svc.SealStorePut(ctx, &transport.SealStorePutRequest{}) },
		"SealStoreGet": func(ctx context.Context) error {
			_, err := svc.SealStoreGet(ctx, &transport.SealStoreGetRequest{})
			return err
		},
		"SealStoreDelete": func(ctx context.Context) error { return svc.SealStoreDelete(ctx, &transport.SealStoreDeleteRequest{}) },
		"SealStoreList":   func(ctx context.Context) error { _, err := svc.SealStoreList(ctx); return err },
		"SealStoreReseal": func(ctx context.Context) error { return svc.SealStoreReseal(ctx, &transport.SealStoreResealRequest{}) },
		"SealStoreStatus": func(ctx context.Context) error { _, err := svc.SealStoreStatus(ctx); return err },

		"SubmitCredential": func(ctx context.Context) error {
			_, err := svc.SubmitCredential(ctx, &transport.CredentialSubmitRequest{})
			return err
		},
		"ListCredentials": func(ctx context.Context) error { _, err := svc.ListCredentials(ctx); return err },
		"GetCredentialStrategy": func(ctx context.Context) error {
			_, err := svc.GetCredentialStrategy(ctx)
			return err
		},

		"TrustRootList": func(ctx context.Context) error {
			_, err := svc.TrustRootList(ctx, &transport.TrustRootListRequest{})
			return err
		},
		"TrustRootGet": func(ctx context.Context) error {
			_, err := svc.TrustRootGet(ctx, &transport.TrustRootRequest{})
			return err
		},
		"TrustRootImport": func(ctx context.Context) error {
			_, err := svc.TrustRootImport(ctx, &transport.TrustRootImportRequest{})
			return err
		},
		"TrustRootQuarantine": func(ctx context.Context) error {
			_, err := svc.TrustRootQuarantine(ctx, &transport.TrustRootRequest{})
			return err
		},
		"TrustRootRemove": func(ctx context.Context) error { return svc.TrustRootRemove(ctx, &transport.TrustRootRequest{}) },
	}
}

// TestPlatformVerbs_NoIdentityRefused is #2664: every platform-scoped verb
// refuses a context with no identity with auth.ErrUnauthenticated, before
// it looks at what is configured.
func TestPlatformVerbs_NoIdentityRefused(t *testing.T) {
	for name, call := range platformVerbs(&XKMSService{}) {
		requireUnauthenticated(t, call(context.Background()), name)
	}
}

// TestPlatformVerbs_SystemIdentityPassesTheScopeCheck proves a bound
// system-tenant identity still passes: on a bare service it reaches the
// configuration check (or the request check) instead of a refusal.
func TestPlatformVerbs_SystemIdentityPassesTheScopeCheck(t *testing.T) {
	for name, call := range platformVerbs(&XKMSService{}) {
		err := call(systemCtx())
		require.Error(t, err, name)
		var bindErr *TenantBindingError
		assert.NotErrorAs(t, err, &bindErr, name)
		assert.NotErrorIs(t, err, auth.ErrUnauthenticated, name)
	}
}

// TestCallerTenant_NoIdentityRefused proves the caller's tenant is never
// taken to be the system tenant for a context with no identity.
func TestCallerTenant_NoIdentityRefused(t *testing.T) {
	_, err := callerTenant(context.Background(), "op")
	requireUnauthenticated(t, err, "background")

	var nilCtx context.Context
	require.NotPanics(t, func() {
		_, err = callerTenant(nilCtx, "op")
	})
	requireUnauthenticated(t, err, "nil context")

	got, err := callerTenant(systemCtx(), "op")
	require.NoError(t, err)
	assert.Equal(t, scope.SystemTenant, got)

	got, err = callerTenant(tenantCtx("acme"), "op")
	require.NoError(t, err)
	assert.Equal(t, scope.TenantName("acme"), got)
}
