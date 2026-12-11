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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/descope/virtualwebauthn"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// newLoginCheckFixture builds a bindingFixture whose service config is changed by tune.
func newLoginCheckFixture(t *testing.T, tune func(*xkmswebauthn.Config)) *bindingFixture {
	t.Helper()
	allowPublicRegistration := true
	cfg := &xkmswebauthn.Config{
		RPID:                    "localhost",
		RPDisplayName:           "test",
		RPOrigins:               []string{"https://localhost"},
		ResidentKeyRequirement:  "preferred",
		AllowPublicRegistration: &allowPublicRegistration,
	}
	if tune != nil {
		tune(cfg)
	}
	stores := webauthntest.NewStores(t)
	svc, err := xkmswebauthn.NewService(xkmswebauthn.ServiceParams{
		Config:          cfg,
		UserStore:       stores.Users,
		SessionStore:    xkmswebauthn.NewMemorySessionStore(),
		CredentialStore: stores.Credentials,
	})
	if err != nil {
		t.Fatalf("webauthn service: %v", err)
	}
	v, err := NewWebAuthnFactorVerifier(svc)
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	f := &bindingFixture{
		v:      v,
		rp:     virtualwebauthn.RelyingParty{Name: cfg.RPDisplayName, ID: cfg.RPID, Origin: cfg.RPOrigins[0]},
		nonces: map[string][]byte{},
	}
	f.a = enrolBindingAccount(t, svc, f.rp, "login-a@example.com", "f-passkey-a")
	f.b = enrolBindingAccount(t, svc, f.rp, "login-b@example.com", "f-passkey-b")
	return f
}

// loginWith runs one login ceremony for f.a, signs it as rp with opts, and verifies it.
func (f *bindingFixture) loginWith(t *testing.T, rp virtualwebauthn.RelyingParty, opts virtualwebauthn.AuthenticatorOptions) error {
	t.Helper()
	nonce, meta, _, err := f.v.BeginChallenge(context.Background(), "system", qrdbtransport.FactorTypeFIDO2, f.a.email)
	if err != nil {
		t.Fatalf("BeginChallenge: %v", err)
	}
	options, err := virtualwebauthn.ParseAssertionOptions(meta["options"])
	if err != nil {
		t.Fatalf("parse assertion options: %v", err)
	}
	opts.UserHandle = f.a.user.WebAuthnID()
	auth := virtualwebauthn.NewAuthenticatorWithOptions(opts)
	auth.AddCredential(f.a.credential)
	assertion := virtualwebauthn.CreateAssertionResponse(rp, auth, f.a.credential, *options)
	return f.v.Verify(context.Background(), f.a.factor, qrdbtransport.VerifyChallenge{
		Type:  qrdbtransport.FactorTypeFIDO2,
		Nonce: nonce,
		MethodMetadata: map[string]string{
			"session_id":    meta["session_id"],
			"assertion":     assertion,
			"credential_id": string(f.a.factor.Credential),
		},
	})
}

func TestWebAuthnFactorVerifier_LoginChecks(t *testing.T) {
	f := newBindingFixture(t)
	t.Run("matching relying party passes", func(t *testing.T) {
		if err := f.loginWith(t, f.rp, virtualwebauthn.AuthenticatorOptions{}); err != nil {
			t.Fatalf("Verify = %v", err)
		}
	})
	t.Run("wrong origin refused", func(t *testing.T) {
		rp := f.rp
		rp.Origin = "https://other.example"
		var sigErr *SignatureVerifyError
		if err := f.loginWith(t, rp, virtualwebauthn.AuthenticatorOptions{}); !errors.As(err, &sigErr) {
			t.Fatalf("Verify = %v, want *SignatureVerifyError", err)
		}
	})
	t.Run("wrong RP ID refused", func(t *testing.T) {
		rp := f.rp
		rp.ID = "other.example"
		var sigErr *SignatureVerifyError
		if err := f.loginWith(t, rp, virtualwebauthn.AuthenticatorOptions{}); !errors.As(err, &sigErr) {
			t.Fatalf("Verify = %v, want *SignatureVerifyError", err)
		}
	})
}

func TestWebAuthnFactorVerifier_UserVerificationRequired(t *testing.T) {
	f := newLoginCheckFixture(t, func(c *xkmswebauthn.Config) { c.UserVerification = "required" })
	t.Run("verified user passes", func(t *testing.T) {
		if err := f.loginWith(t, f.rp, virtualwebauthn.AuthenticatorOptions{}); err != nil {
			t.Fatalf("Verify = %v", err)
		}
	})
	t.Run("missing user verification refused", func(t *testing.T) {
		var sigErr *SignatureVerifyError
		if err := f.loginWith(t, f.rp, virtualwebauthn.AuthenticatorOptions{UserNotVerified: true}); !errors.As(err, &sigErr) {
			t.Fatalf("Verify = %v, want *SignatureVerifyError", err)
		}
	})
}

func TestPKCS11FactorVerifier_EmptyProofRefused(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	sum := sha256.Sum256(der)
	factor := &qrdbsdk.AuthFactor{
		ID:         "pkcs11-f",
		UserID:     1,
		Type:       qrdbsdk.AuthFactorPKCS11,
		Credential: sum[:],
		Metadata: map[string]string{
			"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		},
	}
	v := NewPKCS11FactorVerifier()
	for name, sig := range map[string][]byte{"nil proof": nil, "zero-length proof": {}} {
		t.Run(name, func(t *testing.T) {
			err := v.Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{
				Type:      qrdbtransport.FactorTypePKCS11,
				Nonce:     []byte("login-nonce"),
				Signature: sig,
			})
			var missing *MissingChallengeFieldError
			if !errors.As(err, &missing) || missing.Field != "signature" {
				t.Fatalf("Verify = %v, want *MissingChallengeFieldError for the signature", err)
			}
		})
	}
}
