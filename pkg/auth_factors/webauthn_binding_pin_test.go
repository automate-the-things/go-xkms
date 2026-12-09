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
	"encoding/base64"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// verifyMeta runs Verify with the given method metadata on top of the session and assertion.
func (f *bindingFixture) verifyMeta(sessionID, assertion string, factor *qrdbsdk.AuthFactor, extra map[string]string) error {
	meta := map[string]string{"session_id": sessionID, "assertion": assertion}
	for k, v := range extra {
		meta[k] = v
	}
	return f.v.Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{
		Type:           qrdbtransport.FactorTypeFIDO2,
		Nonce:          f.nonces[sessionID],
		MethodMetadata: meta,
	})
}

func requireBindingRefusal(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("Verify accepted an assertion that does not belong to the factor")
	}
	var credMismatch *CredentialMismatchError
	var userMismatch *FactorUserMismatchError
	if !errors.As(err, &credMismatch) && !errors.As(err, &userMismatch) {
		t.Fatalf("Verify = %T %v, want CredentialMismatchError or FactorUserMismatchError", err, err)
	}
}

func TestWebAuthnFactorVerifier_Pin_RawIDEqualsOtherIDText(t *testing.T) {
	f := newBindingFixture(t)
	cred := newEC2Credential(t)
	cred.ID = []byte(base64.RawURLEncoding.EncodeToString(f.b.factor.Credential))
	c := enrolBindingAccountWithCredential(t, f.v.service, f.rp, "binding-c@example.com", "f-passkey-c", cred)

	t.Run("other user's factor", func(t *testing.T) {
		sessionID, assertion := f.assert(t, "", c)
		requireBindingRefusal(t, f.verifyMeta(sessionID, assertion, f.b.factor, nil))
	})
	t.Run("own credential under other user", func(t *testing.T) {
		sessionID, assertion := f.assert(t, "", c)
		factor := *c.factor
		factor.UserID = f.b.factor.UserID
		requireBindingRefusal(t, f.verifyMeta(sessionID, assertion, &factor, nil))
	})
}

func TestWebAuthnFactorVerifier_Pin_EmptyFactorCredential(t *testing.T) {
	f := newBindingFixture(t)
	for name, cred := range map[string][]byte{"nil": nil, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			sessionID, assertion := f.assert(t, "", f.a)
			factor := *f.a.factor
			factor.Credential = cred
			requireBindingRefusal(t, f.verifyMeta(sessionID, assertion, &factor, nil))
		})
	}
}

func TestWebAuthnFactorVerifier_Pin_UserHandleMetadataIgnored(t *testing.T) {
	f := newBindingFixture(t)
	otherHandle := base64.RawURLEncoding.EncodeToString(xkmswebauthn.HandleFromUserID(f.b.factor.UserID))
	extra := map[string]string{"user_handle_b64": otherHandle}

	t.Run("own factor still passes", func(t *testing.T) {
		sessionID, assertion := f.assert(t, "", f.a)
		if err := f.verifyMeta(sessionID, assertion, f.a.factor, extra); err != nil {
			t.Fatalf("Verify(own factor, other user handle) = %v", err)
		}
	})
	t.Run("named user's factor refused", func(t *testing.T) {
		sessionID, assertion := f.assert(t, "", f.a)
		requireBindingRefusal(t, f.verifyMeta(sessionID, assertion, f.b.factor, extra))
	})
}

func TestWebAuthnFactorVerifier_Pin_SessionConsumedAfterMismatch(t *testing.T) {
	f := newBindingFixture(t)
	sessionID, assertion := f.assert(t, "", f.a)
	requireBindingRefusal(t, f.verifyMeta(sessionID, assertion, f.b.factor, nil))
	err := f.verifyMeta(sessionID, assertion, f.a.factor, nil)
	if err == nil {
		t.Fatal("Verify accepted a session already used by a refused attempt")
	}
	var sigErr *SignatureVerifyError
	if !errors.As(err, &sigErr) {
		t.Fatalf("Verify(reused session) = %T %v, want *SignatureVerifyError", err, err)
	}
}
