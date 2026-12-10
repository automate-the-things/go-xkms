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
	"errors"
	"testing"

	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/auth_factors"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

type embedderVerifier struct {
	factorType qrdbtransport.FactorType
	result     error
}

func (e embedderVerifier) Type() qrdbtransport.FactorType { return e.factorType }

func (e embedderVerifier) Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error {
	return e.result
}

var errEmbedderRefused = errors.New("embedder refused")

// fido2Verifier returns the single fido2 verifier xkmsFactorVerifiers registers.
func fido2Verifier(t *testing.T, o AuthFactorOptions) interface {
	Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error
} {
	t.Helper()
	var found []interface {
		Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error
	}
	for _, v := range xkmsFactorVerifiers(o) {
		if v.Type() == qrdbtransport.FactorTypeFIDO2 {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		t.Fatalf("xkmsFactorVerifiers registered %d fido2 verifiers, want 1", len(found))
	}
	return found[0]
}

func verifyFIDO2(v interface {
	Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error
}) error {
	factor := &qrdb.AuthFactor{ID: "f", UserID: 1, Type: qrdb.AuthFactorFIDO2, Credential: []byte("credential")}
	return v.Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{Type: qrdbtransport.FactorTypeFIDO2})
}

func TestWithXKMSFactorVerifiers_WebAuthnConstructorErrorRefuses(t *testing.T) {
	ctorErr := errors.New("webauthn verifier unavailable")
	orig := newWebAuthnFactorVerifier
	newWebAuthnFactorVerifier = func(*xkmswebauthn.Service) (*auth_factors.WebAuthnFactorVerifier, error) {
		return nil, ctorErr
	}
	t.Cleanup(func() { newWebAuthnFactorVerifier = orig })

	err := verifyFIDO2(fido2Verifier(t, AuthFactorOptions{WebAuthnService: newTestWebAuthnService(t)}))
	var notConfigured *FactorVerifierNotConfiguredError
	if !errors.As(err, &notConfigured) {
		t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
	}
	if !errors.Is(err, ctorErr) {
		t.Fatalf("Verify = %v, want the constructor error", err)
	}
}

func TestWithXKMSFactorVerifiers_EmbedderFIDO2VerifierDecides(t *testing.T) {
	for name, want := range map[string]error{"accepts": nil, "refuses": errEmbedderRefused} {
		t.Run(name, func(t *testing.T) {
			for _, svc := range []*xkmswebauthn.Service{nil, newTestWebAuthnService(t)} {
				o := AuthFactorOptions{WebAuthnService: svc, FIDO2Verifier: embedderVerifier{factorType: qrdbtransport.FactorTypeFIDO2, result: want}}
				if err := verifyFIDO2(fido2Verifier(t, o)); !errors.Is(err, want) {
					t.Fatalf("Verify = %v, want %v", err, want)
				}
			}
		})
	}
}

func TestWithXKMSFactorVerifiers_NoEmbedderVerifierRefuses(t *testing.T) {
	err := verifyFIDO2(fido2Verifier(t, AuthFactorOptions{}))
	var notConfigured *FactorVerifierNotConfiguredError
	if !errors.As(err, &notConfigured) {
		t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
	}
}

func TestWithXKMSFactorVerifiers_EmbedderVerifierWrongTypeRefuses(t *testing.T) {
	o := AuthFactorOptions{FIDO2Verifier: embedderVerifier{factorType: qrdbtransport.FactorTypePIV}}
	err := verifyFIDO2(fido2Verifier(t, o))
	var notConfigured *FactorVerifierNotConfiguredError
	if !errors.As(err, &notConfigured) {
		t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
	}
}
