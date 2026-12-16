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
	"encoding/json"
	"errors"
	"testing"

	"github.com/descope/virtualwebauthn"
	"github.com/go-webauthn/webauthn/protocol"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/webauthntest"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// bindingAccount is one enrolled account: its passkey, its WebAuthn user
// and the qrdb factor record that names the passkey.
type bindingAccount struct {
	email      string
	credential virtualwebauthn.Credential
	user       xkmswebauthn.User
	factor     *qrdbsdk.AuthFactor
}

// bindingFixture is one relying party with two enrolled accounts, A and B,
// behind a single verifier.
type bindingFixture struct {
	v  *WebAuthnFactorVerifier
	rp virtualwebauthn.RelyingParty
	a  bindingAccount
	b  bindingAccount
	// nonces maps a ceremony's session id to the login nonce it returned.
	nonces map[string][]byte
}

func newBindingFixture(t *testing.T) *bindingFixture {
	t.Helper()
	allowPublicRegistration := true
	cfg := &xkmswebauthn.Config{
		RPID:                    "localhost",
		RPDisplayName:           "test",
		RPOrigins:               []string{"https://localhost"},
		ResidentKeyRequirement:  "preferred",
		AllowPublicRegistration: &allowPublicRegistration,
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
	f.a = enrolBindingAccount(t, svc, f.rp, "binding-a@example.com", "f-passkey-a")
	f.b = enrolBindingAccount(t, svc, f.rp, "binding-b@example.com", "f-passkey-b")
	return f
}

func enrolBindingAccount(t *testing.T, svc *xkmswebauthn.Service, rp virtualwebauthn.RelyingParty, email, factorID string) bindingAccount {
	t.Helper()
	return enrolBindingAccountWithCredential(t, svc, rp, email, factorID, newEC2Credential(t))
}

func enrolBindingAccountWithCredential(t *testing.T, svc *xkmswebauthn.Service, rp virtualwebauthn.RelyingParty, email, factorID string, cred virtualwebauthn.Credential) bindingAccount {
	t.Helper()
	ctx := context.Background()
	acct := bindingAccount{email: email, credential: cred}

	regOptions, regSessionID, err := svc.BeginRegistration(ctx, email, "Passkey User")
	if err != nil {
		t.Fatalf("BeginRegistration(%s): %v", email, err)
	}
	regOptionsJSON, err := json.Marshal(regOptions.Response)
	if err != nil {
		t.Fatalf("marshal registration options: %v", err)
	}
	parsedRegOptions, err := virtualwebauthn.ParseAttestationOptions(string(regOptionsJSON))
	if err != nil {
		t.Fatalf("parse attestation options: %v", err)
	}
	attestation := virtualwebauthn.CreateAttestationResponse(rp, virtualwebauthn.NewAuthenticator(), acct.credential, *parsedRegOptions)
	var ccr protocol.CredentialCreationResponse
	if uErr := json.Unmarshal([]byte(attestation), &ccr); uErr != nil {
		t.Fatalf("unmarshal attestation response: %v", uErr)
	}
	parsedAtt, err := ccr.Parse()
	if err != nil {
		t.Fatalf("parse attestation response: %v", err)
	}
	if _, acct.user, err = svc.FinishRegistration(ctx, regSessionID, parsedAtt); err != nil {
		t.Fatalf("FinishRegistration(%s): %v", email, err)
	}
	credentials, err := svc.GetCredentials(ctx, acct.user.WebAuthnID())
	if err != nil || len(credentials) != 1 {
		t.Fatalf("GetCredentials(%s) = %d, %v; want 1 credential", email, len(credentials), err)
	}
	qrdbUserID, err := xkmswebauthn.UserIDFromHandle(acct.user.WebAuthnID())
	if err != nil {
		t.Fatalf("UserIDFromHandle: %v", err)
	}
	acct.factor = &qrdbsdk.AuthFactor{
		ID:         factorID,
		UserID:     qrdbUserID,
		Type:       qrdbsdk.AuthFactorFIDO2,
		Credential: credentials[0].ID,
	}
	return acct
}

// assert begins a ceremony (discoverable for an empty hint, identified for
// an account's email) and returns the session id with signer's assertion.
func (f *bindingFixture) assert(t *testing.T, hint string, signer bindingAccount) (string, string) {
	t.Helper()
	nonce, meta, _, err := f.v.BeginChallenge(context.Background(), "system", qrdbtransport.FactorTypeFIDO2, hint)
	if err != nil {
		t.Fatalf("BeginChallenge(%q): %v", hint, err)
	}
	sessionID := meta["session_id"]
	if sessionID == "" {
		t.Fatal("BeginChallenge did not return a session_id")
	}
	f.nonces[sessionID] = nonce
	options, err := virtualwebauthn.ParseAssertionOptions(meta["options"])
	if err != nil {
		t.Fatalf("parse assertion options: %v", err)
	}
	auth := virtualwebauthn.NewAuthenticatorWithOptions(virtualwebauthn.AuthenticatorOptions{
		UserHandle: signer.user.WebAuthnID(),
	})
	auth.AddCredential(signer.credential)
	return sessionID, virtualwebauthn.CreateAssertionResponse(f.rp, auth, signer.credential, *options)
}

func (f *bindingFixture) verify(sessionID, assertion string, factor *qrdbsdk.AuthFactor) error {
	return f.v.Verify(context.Background(), factor, qrdbtransport.VerifyChallenge{
		Type:  qrdbtransport.FactorTypeFIDO2,
		Nonce: f.nonces[sessionID],
		MethodMetadata: map[string]string{
			"session_id":    sessionID,
			"assertion":     assertion,
			"credential_id": string(factor.Credential),
		},
	})
}

// requireRefused fails unless err is one of the verifier's typed refusals.
func requireRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("Verify accepted an assertion that does not belong to the factor")
	}
	var mismatch *CredentialMismatchError
	var sigErr *SignatureVerifyError
	if !errors.As(err, &mismatch) && !errors.As(err, &sigErr) {
		t.Fatalf("Verify = %T %v, want a typed refusal", err, err)
	}
}

func TestWebAuthnFactorVerifier_Binding_DiscoverableOtherUsersFactor(t *testing.T) {
	f := newBindingFixture(t)
	sessionID, assertion := f.assert(t, "", f.a)
	err := f.verify(sessionID, assertion, f.b.factor)
	requireRefused(t, err)
	var mismatch *CredentialMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("Verify = %v, want *CredentialMismatchError", err)
	}
}

func TestWebAuthnFactorVerifier_Binding_AssertionIDDiffersFromRawID(t *testing.T) {
	f := newBindingFixture(t)
	sessionID, assertion := f.assert(t, "", f.a)
	var body map[string]any
	if err := json.Unmarshal([]byte(assertion), &body); err != nil {
		t.Fatalf("decode assertion: %v", err)
	}
	body["id"] = base64.RawURLEncoding.EncodeToString(f.b.factor.Credential)
	edited, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode assertion: %v", err)
	}
	if _, perr := protocol.ParseCredentialRequestResponseBytes(edited); perr != nil {
		t.Logf("go-webauthn refuses an id/rawId mismatch at parse: %v", perr)
	}
	requireRefused(t, f.verify(sessionID, string(edited), f.b.factor))
}

func TestWebAuthnFactorVerifier_Binding_IdentifiedCeremonyOtherUsersFactor(t *testing.T) {
	f := newBindingFixture(t)
	sessionID, assertion := f.assert(t, f.a.email, f.a)
	err := f.verify(sessionID, assertion, f.b.factor)
	requireRefused(t, err)
	var mismatch *CredentialMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("Verify = %v, want *CredentialMismatchError", err)
	}
}

func TestWebAuthnFactorVerifier_Binding_OwnFactorPasses(t *testing.T) {
	f := newBindingFixture(t)
	for name, hint := range map[string]string{"discoverable": "", "identified": f.a.email} {
		t.Run(name, func(t *testing.T) {
			sessionID, assertion := f.assert(t, hint, f.a)
			if err := f.verify(sessionID, assertion, f.a.factor); err != nil {
				t.Fatalf("Verify(own factor) = %v", err)
			}
		})
	}
}

// TestWebAuthnFactorVerifier_Binding_UserMismatch refuses a factor that
// names the verified credential but another account's user.
func TestWebAuthnFactorVerifier_Binding_UserMismatch(t *testing.T) {
	f := newBindingFixture(t)
	sessionID, assertion := f.assert(t, "", f.a)
	factor := *f.a.factor
	factor.UserID = f.b.factor.UserID
	err := f.verify(sessionID, assertion, &factor)
	var userMismatch *FactorUserMismatchError
	if !errors.As(err, &userMismatch) {
		t.Fatalf("Verify = %v, want *FactorUserMismatchError", err)
	}
}
