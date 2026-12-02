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

	"github.com/descope/virtualwebauthn"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// nonceCeremony is one BeginChallenge ceremony and the signer's assertion for it.
type nonceCeremony struct {
	nonce     []byte
	sessionID string
	assertion string
}

func (f *bindingFixture) ceremony(t *testing.T, signer bindingAccount) nonceCeremony {
	t.Helper()
	nonce, meta, _, err := f.v.BeginChallenge(context.Background(), "system", qrdbtransport.FactorTypeFIDO2, signer.email)
	if err != nil {
		t.Fatalf("BeginChallenge: %v", err)
	}
	options, err := virtualwebauthn.ParseAssertionOptions(meta["options"])
	if err != nil {
		t.Fatalf("parse assertion options: %v", err)
	}
	auth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
		UserHandle: signer.user.WebAuthnID(),
	})
	auth.AddCredential(signer.credential)
	return nonceCeremony{
		nonce:     nonce,
		sessionID: meta["session_id"],
		assertion: virtualwebauthn.CreateAssertionResponse(f.rp, auth, signer.credential, *options),
	}
}

func (f *bindingFixture) verifyWithNonce(c nonceCeremony, nonce []byte) error {
	return f.v.Verify(context.Background(), f.a.factor, qrdbtransport.VerifyChallenge{
		Type:  qrdbtransport.FactorTypeFIDO2,
		Nonce: nonce,
		MethodMetadata: map[string]string{
			"session_id":    c.sessionID,
			"assertion":     c.assertion,
			"credential_id": string(f.a.factor.Credential),
		},
	})
}

func TestWebAuthnFactorVerifier_Nonce_OtherCeremonyRefused(t *testing.T) {
	f := newBindingFixture(t)
	a := f.ceremony(t, f.a)
	b := f.ceremony(t, f.a)
	if string(a.nonce) == string(b.nonce) {
		t.Fatal("two ceremonies returned the same nonce")
	}
	var nonceErr *NonceMismatchError
	if err := f.verifyWithNonce(a, b.nonce); !errors.As(err, &nonceErr) {
		t.Fatalf("Verify of a ceremony's assertion under another ceremony's nonce: err = %v, want *NonceMismatchError", err)
	}
}

func TestWebAuthnFactorVerifier_Nonce_EmptyRefused(t *testing.T) {
	f := newBindingFixture(t)
	a := f.ceremony(t, f.a)
	var nonceErr *NonceMismatchError
	if err := f.verifyWithNonce(a, nil); !errors.As(err, &nonceErr) {
		t.Fatalf("Verify of an assertion without a login nonce: err = %v, want *NonceMismatchError", err)
	}
}

func TestWebAuthnFactorVerifier_Nonce_MatchingPasses(t *testing.T) {
	f := newBindingFixture(t)
	a := f.ceremony(t, f.a)
	if err := f.verifyWithNonce(a, a.nonce); err != nil {
		t.Fatalf("Verify(matching nonce) = %v", err)
	}
}
