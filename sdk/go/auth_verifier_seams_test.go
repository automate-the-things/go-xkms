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
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// verifierFor returns the single verifier xkmsFactorVerifiers registers for ft.
func verifierFor(t *testing.T, o AuthFactorOptions, ft qrdbtransport.FactorType) embedded.FactorVerifier {
	t.Helper()
	var found []embedded.FactorVerifier
	for _, v := range xkmsFactorVerifiers(o) {
		if v.Type() == ft {
			found = append(found, v)
		}
	}
	if len(found) != 1 {
		t.Fatalf("xkmsFactorVerifiers registered %d %s verifiers, want 1", len(found), ft)
	}
	return found[0]
}

// seamOptions sets the explicit verifier field for ft to v.
func seamOptions(ft qrdbtransport.FactorType, v embedded.FactorVerifier) AuthFactorOptions {
	o := AuthFactorOptions{PIVRoots: x509.NewCertPool()}
	switch ft {
	case qrdbtransport.FactorTypeFIDO2:
		o.FIDO2Verifier = v
	case qrdbtransport.FactorTypePIV:
		o.PIVVerifier = v
	case qrdbtransport.FactorTypeMTLS:
		o.MTLSVerifier = v
	case qrdbtransport.FactorTypePKCS11:
		o.PKCS11Verifier = v
	}
	return o
}

var seamTypes = []qrdbtransport.FactorType{
	qrdbtransport.FactorTypePIV,
	qrdbtransport.FactorTypeMTLS,
	qrdbtransport.FactorTypePKCS11,
}

func TestWithXKMSFactorVerifiers_ExplicitSeamDecides(t *testing.T) {
	for _, ft := range seamTypes {
		for name, want := range map[string]error{"accepts": nil, "refuses": errEmbedderRefused} {
			t.Run(string(ft)+"/"+name, func(t *testing.T) {
				o := seamOptions(ft, embedderVerifier{factorType: ft, result: want})
				v := verifierFor(t, o, ft)
				err := v.Verify(context.Background(), &qrdb.AuthFactor{ID: "f", UserID: 1}, qrdbtransport.VerifyChallenge{Type: ft})
				if !errors.Is(err, want) {
					t.Fatalf("Verify = %v, want %v", err, want)
				}
			})
		}
	}
}

func TestWithXKMSFactorVerifiers_ExplicitSeamWrongTypeRefuses(t *testing.T) {
	for _, ft := range seamTypes {
		t.Run(string(ft), func(t *testing.T) {
			o := seamOptions(ft, embedderVerifier{factorType: qrdbtransport.FactorTypeFIDO2})
			v := verifierFor(t, o, ft)
			err := v.Verify(context.Background(), &qrdb.AuthFactor{ID: "f", UserID: 1}, qrdbtransport.VerifyChallenge{Type: ft})
			var notConfigured *FactorVerifierNotConfiguredError
			if !errors.As(err, &notConfigured) {
				t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
			}
		})
	}
}

// pointerSeamVerifier is a FactorVerifier with pointer receivers that read a field.
type pointerSeamVerifier struct {
	factorType qrdbtransport.FactorType
}

func (v *pointerSeamVerifier) Type() qrdbtransport.FactorType { return v.factorType }

func (v *pointerSeamVerifier) Verify(context.Context, *qrdb.AuthFactor, qrdbtransport.VerifyChallenge) error {
	return nil
}

func TestWithXKMSFactorVerifiers_TypedNilSeamRefuses(t *testing.T) {
	types := append([]qrdbtransport.FactorType{qrdbtransport.FactorTypeFIDO2}, seamTypes...)
	for _, ft := range types {
		t.Run(string(ft), func(t *testing.T) {
			var typedNil *pointerSeamVerifier
			o := seamOptions(ft, typedNil)
			v := verifierFor(t, o, ft)
			err := v.Verify(context.Background(), &qrdb.AuthFactor{ID: "f", UserID: 1}, qrdbtransport.VerifyChallenge{Type: ft})
			var notConfigured *FactorVerifierNotConfiguredError
			if !errors.As(err, &notConfigured) {
				t.Fatalf("Verify = %v, want *FactorVerifierNotConfiguredError", err)
			}
		})
	}
}
