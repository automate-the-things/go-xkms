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

package xkms

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/pkg/auth_factors"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
)

var _ embedded.TenantFactorVerifier = verifierAdapter{}

func TestVerifierAdapter_VerifyTenant_WebAuthn(t *testing.T) {
	v, err := auth_factors.NewWebAuthnFactorVerifier(newTestWebAuthnService(t))
	if err != nil {
		t.Fatalf("NewWebAuthnFactorVerifier: %v", err)
	}
	var tv embedded.TenantFactorVerifier = verifierAdapter{webauthn: v}
	factor := &qrdb.AuthFactor{Type: qrdb.AuthFactorFIDO2}

	err = tv.VerifyTenant(context.Background(), "other-tenant", factor, qrdbtransport.VerifyChallenge{})
	var mismatch *auth_factors.TenantMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("VerifyTenant(other tenant) = %v, want *auth_factors.TenantMismatchError", err)
	}

	// The service tenant passes the tenant check and reaches Verify.
	err = tv.VerifyTenant(context.Background(), webauthntest.TenantID, nil, qrdbtransport.VerifyChallenge{})
	var missing *auth_factors.MissingFactorError
	if !errors.As(err, &missing) {
		t.Fatalf("VerifyTenant(service tenant, nil factor) = %v, want *auth_factors.MissingFactorError", err)
	}
}

func TestVerifierAdapter_VerifyTenant_PIVAndPKCS11KeepVerify(t *testing.T) {
	pivv, err := auth_factors.NewPIVHardwareFactorVerifier(x509.NewCertPool(), nil)
	if err != nil {
		t.Fatalf("NewPIVHardwareFactorVerifier: %v", err)
	}
	factor := &qrdb.AuthFactor{Type: qrdb.AuthFactorPKCS11}
	for name, a := range map[string]verifierAdapter{
		"piv":    {piv: pivv},
		"pkcs11": {pkcs11: auth_factors.NewPKCS11FactorVerifier()},
	} {
		t.Run(name, func(t *testing.T) {
			for _, f := range []*qrdb.AuthFactor{nil, factor} {
				want := a.Verify(context.Background(), f, qrdbtransport.VerifyChallenge{})
				got := a.VerifyTenant(context.Background(), "any-tenant", f, qrdbtransport.VerifyChallenge{})
				if want == nil || got == nil || fmt.Sprintf("%T %v", got, got) != fmt.Sprintf("%T %v", want, want) {
					t.Fatalf("VerifyTenant = %T %v, want Verify's %T %v", got, got, want, want)
				}
			}
		})
	}
}
