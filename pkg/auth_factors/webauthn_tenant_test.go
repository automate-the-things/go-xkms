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

package auth_factors

import (
	"context"
	"errors"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
)

func (f *bindingFixture) verifyTenant(tenantID string, c nonceCeremony) error {
	return f.v.VerifyTenant(context.Background(), tenantID, f.a.factor, qrdbtransport.VerifyChallenge{
		Type:  qrdbtransport.FactorTypeFIDO2,
		Nonce: c.nonce,
		MethodMetadata: map[string]string{
			"session_id":    c.sessionID,
			"assertion":     c.assertion,
			"credential_id": string(f.a.factor.Credential),
		},
	})
}

func TestWebAuthnFactorVerifier_VerifyTenant(t *testing.T) {
	f := newBindingFixture(t)
	if got := f.v.service.TenantID(); got != webauthntest.TenantID {
		t.Fatalf("service TenantID() = %q, want %q", got, webauthntest.TenantID)
	}
	for name, tenantID := range map[string]string{"other tenant": "other-tenant", "empty tenant": ""} {
		t.Run(name+" refused", func(t *testing.T) {
			err := f.verifyTenant(tenantID, f.ceremony(t, f.a))
			var mismatch *TenantMismatchError
			if !errors.As(err, &mismatch) {
				t.Fatalf("VerifyTenant(%q) = %v, want *TenantMismatchError", tenantID, err)
			}
		})
	}
	t.Run("service tenant passes", func(t *testing.T) {
		if err := f.verifyTenant(webauthntest.TenantID, f.ceremony(t, f.a)); err != nil {
			t.Fatalf("VerifyTenant(service tenant) = %v", err)
		}
	})
}
