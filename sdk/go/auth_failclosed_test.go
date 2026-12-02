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
	"testing"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// TestWithXKMSFactorVerifiers_MissingDependencyRefuses checks that a fido2 or
// piv login with no proof is refused when the verifier's dependency is unset.
func TestWithXKMSFactorVerifiers_MissingDependencyRefuses(t *testing.T) {
	cases := []struct {
		name       string
		factorType qrdbtransport.FactorType
		authType   qrdb.AuthFactorType
	}{
		{"fido2_no_webauthn_service", qrdbtransport.FactorTypeFIDO2, qrdb.AuthFactorFIDO2},
		{"piv_no_roots", qrdbtransport.FactorTypePIV, qrdb.AuthFactorPIV},
	}
	verifiers := missingFactorVerifiers(AuthFactorOptions{})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var v interface {
				Type() qrdbtransport.FactorType
				Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error
			}
			for _, candidate := range verifiers {
				if candidate.Type() == tc.factorType {
					v = candidate
				}
			}
			if v == nil {
				t.Fatalf("no verifier registered for %s", tc.factorType)
			}
			factor := &qrdb.AuthFactor{ID: "f", UserID: 1, Type: tc.authType, Credential: []byte("credential")}
			err := v.Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{Type: tc.factorType})
			var notConfigured *FactorVerifierNotConfiguredError
			if !errors.As(err, &notConfigured) {
				t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
			}
		})
	}
}

// TestWithXKMSFactorVerifiers_DependencyPresentKeepsVerifier checks that no
// refusing verifier replaces a configured one.
func TestWithXKMSFactorVerifiers_DependencyPresentKeepsVerifier(t *testing.T) {
	got := missingFactorVerifiers(AuthFactorOptions{
		WebAuthnService: newTestWebAuthnService(t),
		PIVRoots:        x509.NewCertPool(),
	})
	if len(got) != 0 {
		t.Fatalf("missingFactorVerifiers with both dependencies = %d verifiers, want 0", len(got))
	}
}
