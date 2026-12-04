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
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// WebAuthnFactorVerifier adapts xkms's pkg/webauthn.Service to qrdb's
// FactorVerifier interface. It is registered with the qrdb embedded
// transport via WithFactorVerifier so FactorClient.Verify routes WebAuthn
// challenges through xkms's WebAuthn relying-party logic.
//
// The adapter's Verify path:
//
//  1. Confirm factor is active (RevokedAt == nil). qrdb's resolver
//     pre-checks but defense-in-depth here.
//  2. Confirm the persisted Credential lookup-key matches the challenge
//     identifier (FactorID or MethodMetadata["credential_id"]).
//  3. Drive xkms's webauthn.Service.FinishLogin with the supplied session
//     id (carried in MethodMetadata["session_id"]) and assertion bytes.
//     FinishLogin refuses an account that is not active or whose
//     auth-method policy withdraws WebAuthn, so no factor is satisfied for
//     it (go-xkms#1298).
//
// FactorClient.Enroll persists the credential record on the qrdb side and
// is the canonical path for new factors. Hardware-side enrollment is
// performed by xkms's BeginRegistration / FinishRegistration flow exposed
// through the xkms HTTP handlers; this adapter validates assertions only.
type WebAuthnFactorVerifier struct {
	service *xkmswebauthn.Service
}

// NewWebAuthnFactorVerifier constructs a verifier wrapping the given xkms
// webauthn service. The service must already be configured with a User /
// Session / Credential store.
func NewWebAuthnFactorVerifier(service *xkmswebauthn.Service) (*WebAuthnFactorVerifier, error) {
	if service == nil {
		return nil, &NilServiceError{Adapter: "webauthn"}
	}
	return &WebAuthnFactorVerifier{service: service}, nil
}

// Type returns transport.FactorTypeFIDO2.
func (v *WebAuthnFactorVerifier) Type() qrdbtransport.FactorType {
	return qrdbtransport.FactorTypeFIDO2
}

// Verify exercises xkms's WebAuthn verification path for the given
// challenge against the persisted factor.
//
// The challenge MUST carry:
//
//   - challenge.Nonce: the login nonce BeginChallenge returned; the
//     assertion's clientData challenge must be its base64url encoding.
//   - challenge.MethodMetadata["session_id"]: the WebAuthn session id
//     returned by an earlier BeginLogin call.
//   - challenge.MethodMetadata["assertion"]: the base64url-encoded
//     parsed assertion JSON. Implementations that pre-parse the
//     assertion may pass it via challenge.Signature.
//
// On success, returns nil. On any failure, returns a typed error.
func (v *WebAuthnFactorVerifier) Verify(ctx context.Context, factor *qrdbsdk.AuthFactor, challenge qrdbtransport.VerifyChallenge) error {
	if v.service == nil {
		return &NilServiceError{Adapter: "webauthn"}
	}
	if factor == nil {
		return &MissingFactorError{}
	}
	if factor.RevokedAt != nil {
		return &qrdbsdk.FactorRevokedError{FactorID: factor.ID}
	}
	if factor.Type != qrdbsdk.AuthFactorFIDO2 {
		return &qrdbsdk.FactorTypeUnsupportedError{Type: string(factor.Type)}
	}

	// Early refusal only: the binding decision uses the verified credential.
	if credID := challenge.MethodMetadata["credential_id"]; credID != "" {
		if !bytes.Equal([]byte(credID), factor.Credential) && credID != string(factor.Credential) {
			return &CredentialMismatchError{}
		}
	}

	if challenge.MethodMetadata == nil && len(challenge.Nonce) == 0 {
		return &MissingMethodMetadataError{Field: "session_id"}
	}
	sessionID := challenge.MethodMetadata["session_id"]
	if sessionID == "" && len(challenge.Nonce) == 0 {
		return &MissingMethodMetadataError{Field: "session_id"}
	}

	// Parse the WebAuthn assertion the client produced. It arrives either as
	// the base64url/JSON blob in MethodMetadata["assertion"] (the unified
	// login path threads it there) or, for callers that route it through the
	// signature field, in challenge.Signature.
	assertionRaw := challenge.MethodMetadata["assertion"]
	if assertionRaw == "" && len(challenge.Signature) > 0 {
		assertionRaw = string(challenge.Signature)
	}
	if assertionRaw == "" {
		return &MissingMethodMetadataError{Field: "assertion"}
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes([]byte(assertionRaw))
	if err != nil {
		return &SignatureVerifyError{Reason: "parse webauthn assertion: " + err.Error()}
	}

	if sessionID == "" {
		var userID []byte
		if factor.UserID != 0 {
			userID = xkmswebauthn.HandleFromUserID(factor.UserID)
		}
		return v.verifyNonce(ctx, factor, challenge, userID, parsed)
	}

	// FinishAssertion verifies the assertion signature, RP id/origin, and
	// sign counter against the stored credential and consumes the session.
	// The session alone decides the ceremony; caller metadata is not used.
	// The binding check runs inside FinishAssertion, before the stored sign
	// counter and LastUsedAt move: a valid assertion satisfies only the factor
	// that names the credential go-webauthn verified, owned by its user.
	var bindErr error
	bind := func(user xkmswebauthn.User, verifiedCredID []byte) error {
		if len(verifiedCredID) == 0 || !bytes.Equal(verifiedCredID, factor.Credential) {
			bindErr = &CredentialMismatchError{}
		} else if factor.UserID == 0 || user == nil || !bytes.Equal(user.WebAuthnID(), xkmswebauthn.HandleFromUserID(factor.UserID)) {
			bindErr = &FactorUserMismatchError{}
		}
		return bindErr
	}
	if !nonceMatchesClientData(challenge.Nonce, parsed.Response.CollectedClientData.Challenge) {
		return &NonceMismatchError{}
	}
	if _, _, ferr := v.service.FinishAssertion(ctx, sessionID, parsed, bind); ferr != nil {
		if bindErr != nil {
			return bindErr
		}
		return &SignatureVerifyError{Reason: "webauthn assertion verification failed: " + ferr.Error()}
	}
	return nil
}

// VerifyTenant implements the qrdb embedded TenantFactorVerifier capability:
// it refuses a login whose tenant is not the WebAuthn service's tenant, then
// runs Verify.
func (v *WebAuthnFactorVerifier) VerifyTenant(ctx context.Context, tenantID string, factor *qrdbsdk.AuthFactor, challenge qrdbtransport.VerifyChallenge) error {
	if v.service == nil {
		return &NilServiceError{Adapter: "webauthn"}
	}
	if tenantID == "" || tenantID != v.service.TenantID() {
		return &TenantMismatchError{}
	}
	return v.Verify(ctx, factor, challenge)
}

// BeginChallenge implements the qrdb embedded FactorChallenger capability so
// WebAuthn login flows through the unified qrdb Begin/Finish ceremony. It opens
// a WebAuthn assertion ceremony on the relying-party service and returns the
// raw challenge bytes (qrdb's "nonce") plus the metadata the client needs to
// drive navigator.credentials.get() and that the verifier needs at FinishLogin:
//
//   - metadata["options"]:    the JSON PublicKeyCredentialRequestOptions.
//   - metadata["session_id"]: the RP session id (echoed back at Verify time).
//
// tenantID scopes per-tenant RP configuration; for a single-RP service it is
// advisory. An empty hint drives the discoverable-credential flow.
// verifyNonce verifies an assertion over challenge.Nonce with the factor's stored credential.
func (v *WebAuthnFactorVerifier) verifyNonce(ctx context.Context, factor *qrdbsdk.AuthFactor, challenge qrdbtransport.VerifyChallenge, userID []byte, parsed *protocol.ParsedCredentialAssertionData) error {
	if !bytes.Equal(parsed.RawID, factor.Credential) {
		return &CredentialMismatchError{}
	}
	if userID == nil {
		userID = parsed.Response.UserHandle
	}
	creds, err := v.service.GetCredentials(ctx, userID)
	if err != nil {
		return err
	}
	var stored *xkmswebauthn.Credential
	for _, c := range creds {
		if bytes.Equal(c.ID, factor.Credential) {
			stored = c
			break
		}
	}
	if stored == nil {
		return &CredentialMismatchError{}
	}
	owner, err := v.service.GetUser(ctx, stored.UserID)
	if err != nil {
		return &SignatureVerifyError{Reason: "webauthn assertion verification failed"}
	}
	// The owning account must still be active with WebAuthn among its AuthMethods.
	if xkmswebauthn.CheckAccountStanding(owner) != nil {
		return &SignatureVerifyError{Reason: "webauthn assertion verification failed"}
	}
	cfg := v.service.Config()
	requireUV := challenge.MethodMetadata["user_verification"] == "required" ||
		(cfg != nil && cfg.UserVerification == "required")
	_, err = v.service.VerifyAssertion(ctx, &xkmswebauthn.AssertionVerification{
		Challenge:               challenge.Nonce,
		RequireUserPresence:     true,
		RequireUserVerification: requireUV,
		Credential:              stored,
		Assertion:               parsed,
	})
	return err
}

func (v *WebAuthnFactorVerifier) BeginChallenge(ctx context.Context, tenantID string, factorType qrdbtransport.FactorType, hint string) ([]byte, map[string]string, time.Time, error) {
	if v == nil || v.service == nil {
		return nil, nil, time.Time{}, &NilServiceError{Adapter: "webauthn"}
	}
	if factorType != qrdbtransport.FactorTypeFIDO2 {
		return nil, nil, time.Time{}, &qrdbsdk.FactorTypeUnsupportedError{Type: string(factorType)}
	}

	// A non-empty hint (username or email) scopes the ceremony to that user's
	// credentials; otherwise nil requests a discoverable-credential ceremony.
	// The hint is tried as an email first and then as a username, so an email
	// login is never shadowed and a user without an email is found too.
	// An account that may not log in (xkmswebauthn.CheckAccountStanding) is
	// treated exactly like an unknown hint, so the ceremony's shape does not
	// reveal its state; Verify refuses it regardless (go-xkms#1298).
	var userID []byte
	u, err := v.resolveHint(ctx, hint)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	if u != nil && xkmswebauthn.CheckAccountStanding(u) == nil {
		userID = u.WebAuthnID()
	}

	options, sessionID, err := v.service.BeginLogin(ctx, userID)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	optionsJSON, err := json.Marshal(options)
	if err != nil {
		return nil, nil, time.Time{}, err
	}
	meta := map[string]string{
		"session_id": sessionID,
		"options":    string(optionsJSON),
	}
	return []byte(options.Response.Challenge), meta, time.Time{}, nil
}

// resolveHint returns the user a login hint names, looking it up as an
// email and then, only when no account has that email, as a username. It
// returns nil for an empty hint or one that resolves to nobody, and the
// lookup error for any failure other than not found.
func (v *WebAuthnFactorVerifier) resolveHint(ctx context.Context, hint string) (xkmswebauthn.User, error) {
	if hint == "" {
		return nil, nil
	}
	u, err := v.service.GetUserByEmail(ctx, hint)
	if err == nil && u != nil {
		return u, nil
	}
	if err != nil && !errors.Is(err, xkmswebauthn.ErrUserNotFound) {
		return nil, err
	}
	u, err = v.service.GetUserByUsername(ctx, hint)
	if err == nil && u != nil {
		return u, nil
	}
	if err != nil && !errors.Is(err, xkmswebauthn.ErrUserNotFound) {
		return nil, err
	}
	return nil, nil
}

// Compile-time interface assertion. The qrdb embedded transport's
// FactorVerifier is the contract this adapter satisfies; it lives in
// the embedded sub-package, so we only confirm the structural method
// set here (Type / Verify) and assert at the registration site in
// pkg/sdk/auth.go.
var _ qrdbWebAuthnVerifier = (*WebAuthnFactorVerifier)(nil)

// qrdbWebAuthnVerifier mirrors the embedded.FactorVerifier shape so
// auth_factors does not import the embedded sub-package directly. The
// SDK wiring file performs the embedded.FactorVerifier registration.
type qrdbWebAuthnVerifier interface {
	Type() qrdbtransport.FactorType
	Verify(ctx context.Context, factor *qrdbsdk.AuthFactor, challenge qrdbtransport.VerifyChallenge) error
}

// NilServiceError is returned when the adapter is constructed with a
// nil service or used before a service is wired.
type NilServiceError struct {
	Adapter string
}

// Error implements error.
func (e *NilServiceError) Error() string {
	if e == nil || e.Adapter == "" {
		return "auth_factors: nil service"
	}
	return "auth_factors: nil " + e.Adapter + " service"
}

// MissingFactorError is returned when Verify is called with a nil
// factor argument.
type MissingFactorError struct{}

// Error implements error.
func (e *MissingFactorError) Error() string {
	return "auth_factors: factor is nil"
}

// CredentialMismatchError is returned when the challenge identifies a
// credential that does not match the persisted factor.
type CredentialMismatchError struct{}

// Error implements error.
func (e *CredentialMismatchError) Error() string {
	return "auth_factors: challenge credential does not match persisted factor"
}

// FactorUserMismatchError is returned when the user a verified assertion
// authenticated is not the user that owns the persisted factor.
type FactorUserMismatchError struct{}

// Error implements error.
func (e *FactorUserMismatchError) Error() string {
	return "auth_factors: authenticated user does not own persisted factor"
}

// nonceMatchesClientData reports whether the clientData challenge is the
// unpadded base64url encoding of a non-empty login nonce, in constant time.
func nonceMatchesClientData(nonce []byte, clientChallenge string) bool {
	if len(nonce) == 0 {
		return false
	}
	want := base64.RawURLEncoding.EncodeToString(nonce)
	return subtle.ConstantTimeCompare([]byte(want), []byte(clientChallenge)) == 1
}

// NonceMismatchError is returned when the assertion does not answer the
// login challenge's nonce.
type NonceMismatchError struct{}

// Error implements error.
func (e *NonceMismatchError) Error() string {
	return "auth_factors: assertion does not answer the login nonce"
}

// TenantMismatchError is returned when a login's tenant is not the tenant
// the WebAuthn service is bound to.
type TenantMismatchError struct{}

// Error implements error.
func (e *TenantMismatchError) Error() string {
	return "auth_factors: login tenant does not match the webauthn service tenant"
}

// MissingMethodMetadataError is returned when the challenge omits a
// required MethodMetadata field.
type MissingMethodMetadataError struct {
	// Field is the missing key name.
	Field string
}

// Error implements error.
func (e *MissingMethodMetadataError) Error() string {
	if e == nil || e.Field == "" {
		return "auth_factors: missing method metadata"
	}
	return "auth_factors: missing method metadata: " + e.Field
}

// VerifyNotSupportedError is returned when the verifier cannot complete
// the requested verification path through this entry-point.
type VerifyNotSupportedError struct {
	Reason string
}

// Error implements error.
func (e *VerifyNotSupportedError) Error() string {
	if e == nil || e.Reason == "" {
		return "auth_factors: verification not supported"
	}
	return "auth_factors: verification not supported: " + e.Reason
}

// errBadChallenge is a sentinel wrapper to allow errors.Is() consumers
// to detect the unsupported path without type-asserting against the
// concrete type.
var errBadChallenge = errors.New("auth_factors: bad challenge")

// Is implements errors.Is for VerifyNotSupportedError so callers can
// treat the path as a generic bad-challenge condition when desired.
func (e *VerifyNotSupportedError) Is(target error) bool {
	return target == errBadChallenge
}
