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
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	// The go-qrdb SDK does not export the user service's activation and
	// lifecycle errors yet; internal/buildgates allow-lists this import.
	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	xkmswebauthn "github.com/jeremyhahn/go-xkms/pkg/webauthn"
)

// This file implements the administrator-issued enrollment invitation flow
// (go-xkms#1294 part B): how a provisioned account with zero passkeys
// enrolls its first credential.
//
// An admin creates a user through CreateUser (servicer_user.go), which
// creates it LifecyclePending and mints a single-use invitation through
// s.inviteStore. The invitee redeems the token through exactly one of the
// two entry points below — FIDO2 (BeginInviteRegistration /
// FinishInviteRegistration) or PIV (ActivateInvitePIV).
//
// FIDO2 binds the first credential, activates the account, and redeems the
// invitation, in that order. The ceremony session must belong to the user
// the invitation names: the webauthn finish refuses any other account's
// session before it persists a credential. The single-use session (taken
// atomically) serialises concurrent finishes of one ceremony, and a failure
// before activation leaves the invitation intact and the token retryable;
// activation is confirmed (by re-reading the account on an ambiguous
// write) before the token is spent.
//
// PIV runs validate, bind and activate, redeem: the certificate chain and the
// pending account are checked first, then the binding and the activation are
// one conditional commit on the pending account, so of concurrent requests
// only one binds a certificate. The invitation is redeemed only after that
// commit: a failure before it leaves the invitation redeemable for a retry.
//
// Every unauthenticated lookup collapses "not found", "expired" and
// "already redeemed" into ErrInviteUnusable (classifyInviteError): telling a
// stranger a token exists but is spent confirms a real user was invited,
// which is the enumeration an opaque token exists to prevent.

// InviteStore is the tenant-routed invitation lifecycle surface CreateUser
// and every invite-redemption entry point consume. It is not a
// re-declaration of qrdb's invitation logic, only the seam pkg/compose wires
// its one production implementation through (see SetInviteStore's doc
// comment on XKMSService and pkg/compose/invite.go's
// tenantPrefixedInviteStore, built unconditionally over the StorageFactory
// seam every other xkmsd subsystem uses, so invitations work in the default
// configuration with no fallback branch).
type InviteStore interface {
	// Create issues an invitation for userID in tenantID and returns the
	// plaintext token, which is returned exactly once and is not
	// recoverable afterwards.
	Create(ctx context.Context, userID, tenantID string, ttl time.Duration) (token string, entity *qrdbsdk.InviteEntity, err error)

	// Lookup resolves a token within tenantID without consuming it.
	Lookup(ctx context.Context, tenantID, token string) (*qrdbsdk.InviteEntity, error)

	// Redeem consumes a token within tenantID exactly once.
	Redeem(ctx context.Context, tenantID, token string) (*qrdbsdk.InviteEntity, error)
}

// InviteConfig controls the operator-configured invitation link base URL and
// TTL bounds. The zero value is usable: an empty PublicBaseURL yields a link
// carrying no origin (only the path), and empty TTL bounds fall back to
// qrdbsdk.DefaultInviteTTL and a 7-day cap.
type InviteConfig struct {
	// PublicBaseURL is the externally reachable origin (and any UI path
	// prefix) invitation links are built from, e.g. "https://kms.example.com/ui".
	// It is never derived from a request's Host header.
	PublicBaseURL string

	// DefaultTTL is how long an invitation stays redeemable when the caller
	// does not request a specific one. Zero defaults to qrdbsdk.DefaultInviteTTL.
	DefaultTTL time.Duration

	// MaxTTL caps a requested TTL; a request above it is clamped, not
	// refused. Zero defaults to 7 days.
	MaxTTL time.Duration
}

// defaultMaxInviteTTL is the fallback cap applied when InviteConfig.MaxTTL is
// zero: long enough that a legitimately delayed invitee is not locked out,
// short enough that a forgotten invitation stops being a live credential.
const defaultMaxInviteTTL = 7 * 24 * time.Hour

// effectiveInviteTTL resolves requested against the configured default and
// cap. A non-positive request takes the configured default; anything above
// the configured (or fallback) cap is clamped down to it.
func (s *XKMSService) effectiveInviteTTL(requested time.Duration) time.Duration {
	def := s.inviteConfig.DefaultTTL
	if def <= 0 {
		def = qrdbsdk.DefaultInviteTTL
	}
	max := s.inviteConfig.MaxTTL
	if max <= 0 {
		max = defaultMaxInviteTTL
	}
	ttl := requested
	if ttl <= 0 {
		ttl = def
	}
	if ttl > max {
		ttl = max
	}
	return ttl
}

// buildInviteURL renders the invitation link an operator's mail or chat
// message carries, from the configured public base URL — never from a
// request's Host header, so the WebAuthn ceremony's RP ID (which must match
// the origin the browser loads the ceremony from) stays the value the
// operator configured, and an admin's own client address never leaks into a
// link mailed to someone else. An empty PublicBaseURL yields a path-only
// value, which is only useful for a caller inspecting the token directly.
func (s *XKMSService) buildInviteURL(tenantID, token string) string {
	base := strings.TrimRight(s.inviteConfig.PublicBaseURL, "/")
	return base + "/#/invite/" + url.PathEscape(tenantID) + "/" + url.PathEscape(token)
}

// classifyInviteError collapses qrdb's invite sentinels into the one opaque
// answer every unauthenticated caller gets (ErrInviteUnusable); anything
// else is a genuine operational failure and keeps its own detail.
func classifyInviteError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, qrdbsdk.ErrInviteNotFound),
		errors.Is(err, qrdbsdk.ErrInviteExpired),
		errors.Is(err, qrdbsdk.ErrInviteAlreadyRedeemed),
		errors.Is(err, qrdbsdk.ErrInviteEmptyToken):
		return ErrInviteUnusable
	default:
		return &ErrUserOperation{Operation: "lookup invite", Err: err}
	}
}

// inviteUserID decodes an invitation's stored subject (qrdb's uint64 user id,
// carried as a string — see invite.Entity.UserID) back into the numeric id.
// A malformed value is reported the same opaque way as any other unusable
// invitation: it cannot be a live token this service issued.
func inviteUserID(entity *qrdbsdk.InviteEntity) (uint64, error) {
	id, err := strconv.ParseUint(entity.UserID, 10, 64)
	if err != nil {
		return 0, ErrInviteUnusable
	}
	return id, nil
}

// createInvite mints a single-use invitation for u in tenantID and returns
// the plaintext token, the link built from it, and its expiry. Called by
// CreateUser (servicer_user.go) immediately after the account is created
// pending; the caller rolls the account back if this fails, so a user never
// exists in a state nothing can activate.
func (s *XKMSService) createInvite(ctx context.Context, tenantID string, userID uint64, requestedTTL time.Duration) (*transport.InviteInfo, error) {
	if s.inviteStore == nil {
		return nil, ErrNotConfigured
	}
	ttl := s.effectiveInviteTTL(requestedTTL)
	token, entity, err := s.inviteStore.Create(inviteStoreContext(ctx), strconv.FormatUint(userID, 10), tenantID, ttl)
	if err != nil {
		return nil, &ErrUserOperation{Operation: "create invite", Err: err}
	}
	return &transport.InviteInfo{
		Token:     token,
		URL:       s.buildInviteURL(tenantID, token),
		ExpiresAt: entity.ExpiresAt,
	}, nil
}

// GetInvite resolves a still-usable invitation's metadata without consuming
// it, for an unauthenticated activation page to render. Every failure —
// absent, expired, redeemed, or a token naming a user record that is no
// longer readable — answers with the one opaque ErrInviteUnusable.
// Implements transport.InviteServicer.
func (s *XKMSService) GetInvite(ctx context.Context, req *transport.GetInviteRequest) (*transport.GetInviteResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if s.inviteStore == nil || s.inviteUserClient() == nil {
		return nil, ErrNotConfigured
	}
	entity, err := s.inviteStore.Lookup(inviteStoreContext(ctx), req.TenantID, req.Token)
	if err != nil {
		return nil, classifyInviteError(err)
	}
	ctx = bindInviteTenant(ctx, req.TenantID)
	userID, err := inviteUserID(entity)
	if err != nil {
		return nil, err
	}
	u, err := s.inviteUserClient().GetUser(ctx, req.TenantID, userID)
	if err != nil {
		return nil, ErrInviteUnusable
	}
	return &transport.GetInviteResponse{
		Email:       u.Email,
		DisplayName: u.Name,
		ExpiresAt:   entity.ExpiresAt,
		Methods:     []string{"webauthn", "piv"},
	}, nil
}

// BeginInviteRegistration opens the invite-authorized WebAuthn registration
// ceremony: the invitation authorizes enrolling the FIRST credential of the
// PENDING account it names, which is the one case an unauthenticated caller
// may ever start a registration ceremony for (go-xkms#1294 part B; compare
// pkg/webauthn.Service.BeginRegistration, which refuses every other case).
// Implements transport.InviteServicer.
func (s *XKMSService) BeginInviteRegistration(ctx context.Context, req *transport.BeginInviteRegistrationRequest) (*transport.BeginInviteRegistrationResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if s.inviteStore == nil || s.webAuthn() == nil || s.inviteUserClient() == nil {
		return nil, ErrNotConfigured
	}
	entity, err := s.inviteStore.Lookup(inviteStoreContext(ctx), req.TenantID, req.Token)
	if err != nil {
		return nil, classifyInviteError(err)
	}
	// After the lookup: an unknown invite answers the same for any tenant,
	// so the refusal does not reveal the served tenant (ruling 1041 (2)).
	if err := s.ensureInviteTenantServed(req.TenantID); err != nil {
		return nil, err
	}
	ctx = bindInviteTenant(ctx, req.TenantID)
	userID, err := inviteUserID(entity)
	if err != nil {
		return nil, err
	}
	if _, err := s.inviteUserClient().GetUser(ctx, req.TenantID, userID); err != nil {
		return nil, ErrInviteUnusable
	}

	// The invite's own account, by id, in the invite's validated tenant
	// (bound on ctx): never re-resolve its email in the WebAuthn store's
	// configured scope.
	invitedHandle := xkmswebauthn.HandleFromUserID(userID)

	// An account whose credential was stored under this invitation but
	// whose activation then failed resumes with a possession proof: the
	// options are a WebAuthn get for exactly that credential, answered
	// through FinishInviteRegistration.
	var options any
	ceremony := transport.InviteCeremonyGet
	assertion, sessionID, err := s.webAuthn().BeginInviteResume(ctx, invitedHandle, entity.CreatedAt)
	switch {
	case err == nil:
		options = assertion
	case errors.Is(err, xkmswebauthn.ErrInviteNotResumable):
		creation, regSessionID, regErr := s.webAuthn().BeginInviteRegistrationForUser(ctx, invitedHandle)
		if regErr != nil {
			if errors.Is(regErr, xkmswebauthn.ErrRegistrationRefused) {
				return nil, ErrInviteUnusable
			}
			return nil, &ErrWebAuthnCeremony{Operation: "begin invite registration", Err: regErr}
		}
		options, sessionID, ceremony = creation, regSessionID, transport.InviteCeremonyCreate
	default:
		return nil, &ErrWebAuthnCeremony{Operation: "begin invite resume", Err: err}
	}
	optsJSON, err := json.Marshal(options)
	if err != nil {
		return nil, &ErrWebAuthnCeremony{Operation: "marshal options", Err: err}
	}
	return &transport.BeginInviteRegistrationResponse{SessionID: sessionID, OptionsJSON: string(optsJSON), Ceremony: ceremony}, nil
}

// FinishInviteRegistration completes the invite-authorized WebAuthn
// registration ceremony: it binds the credential to the still-pending
// account, activates the account, and redeems the invitation, in that safe
// order (see the file doc comment). Implements transport.InviteServicer.
func (s *XKMSService) FinishInviteRegistration(ctx context.Context, req *transport.FinishInviteRegistrationRequest) (*transport.FinishInviteRegistrationResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if s.inviteStore == nil || s.webAuthn() == nil || s.inviteUserClient() == nil {
		return nil, ErrNotConfigured
	}
	// Looked up (not redeemed) BEFORE the ceremony is validated: the
	// expensive, failure-prone work must not burn a single-use token when it
	// fails, and a caller whose attestation is rejected can retry with a
	// working authenticator instead of needing to be re-invited.
	entity, err := s.inviteStore.Lookup(inviteStoreContext(ctx), req.TenantID, req.Token)
	if err != nil {
		return nil, classifyInviteError(err)
	}
	// The ceremony must be the one begun for THIS invitation's user: the
	// webauthn finish refuses a session of any other account before it
	// persists a credential, so one live token cannot complete (and
	// activate) a ceremony begun with another.
	inviteeID, err := inviteUserID(entity)
	if err != nil {
		return nil, err
	}
	// After the lookup, as in BeginInviteRegistration (ruling 1041 (2)).
	if err := s.ensureInviteTenantServed(req.TenantID); err != nil {
		return nil, err
	}
	ctx = bindInviteTenant(ctx, req.TenantID)

	// The answer is either the attestation of a new enrolment or, after a
	// finish whose credential was stored but whose activation then failed,
	// the assertion answering BeginInviteResume's get ceremony. Re-sending
	// the attestation proves nothing (its credential ID and public key are
	// public), so only a valid assertion by the enrolled credential over
	// the resume session's challenge resumes. Both are bound to this
	// invitation's account; neither touches another invitation.
	invitedHandle := xkmswebauthn.HandleFromUserID(inviteeID)
	var user xkmswebauthn.User
	// enrolled names the passkey a fresh enrolment stores; a resume stores none.
	var enrolled []byte
	if parsed, perr := protocol.ParseCredentialCreationResponseBody(strings.NewReader(req.AttestationJSON)); perr == nil {
		enrolled = parsed.RawID
		user, err = s.webAuthn().FinishInviteRegistration(ctx, req.SessionID, invitedHandle, parsed)
	} else if asserted, aerr := protocol.ParseCredentialRequestResponseBody(strings.NewReader(req.AttestationJSON)); aerr == nil {
		user, err = s.webAuthn().FinishInviteResume(ctx, req.SessionID, invitedHandle, entity.CreatedAt, asserted)
	} else {
		// No assertion: the session is still claimed, so a refused
		// answer leaves no challenge to sign later.
		_, _ = s.webAuthn().FinishInviteResume(ctx, req.SessionID, invitedHandle, entity.CreatedAt, nil)
		return nil, &ErrWebAuthnCeremony{Operation: "parse attestation", Err: perr}
	}
	if err != nil {
		if errors.Is(err, xkmswebauthn.ErrRegistrationRefused) || errors.Is(err, xkmswebauthn.ErrInviteNotResumable) {
			return nil, ErrInviteUnusable
		}
		return nil, &ErrWebAuthnCeremony{Operation: "finish invite registration", Err: err}
	}

	userID, err := xkmswebauthn.UserIDFromHandle(user.WebAuthnID())
	if err != nil {
		return nil, &ErrUserOperation{Operation: "decode invite user handle", Err: err}
	}
	// Defence in depth: the enrolled account is the invited one.
	if userID != inviteeID {
		return nil, ErrInviteUnusable
	}

	if err := s.activateInviteUser(ctx, req.TenantID, userID, enrolled); err != nil {
		return nil, err
	}
	if _, err := s.inviteStore.Redeem(inviteStoreContext(ctx), req.TenantID, req.Token); err != nil {
		if errors.Is(err, qrdbsdk.ErrInviteAlreadyRedeemed) {
			return nil, ErrInviteUnusable
		}
		return nil, &ErrUserOperation{Operation: "redeem invite", Err: err}
	}
	return &transport.FinishInviteRegistrationResponse{UserID: userID}, nil
}

// ActivateInvitePIV completes PIV invite activation in the safe order
// validate, bind and activate, redeem: it verifies the presented
// certificate's chain against the CA's trust roots and checks the account is
// still pending, then binds the certificate's SPKI thumbprint to the account
// and activates it in one conditional commit, and only then redeems the
// invitation. Of concurrent requests only the one whose conditional commit
// finds the account pending binds; a request that fails before that commit
// leaves the invitation redeemable for a retry.
func (s *XKMSService) ActivateInvitePIV(ctx context.Context, req *transport.ActivateInvitePIVRequest) (*transport.ActivateInvitePIVResponse, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if s.inviteStore == nil || s.inviteUserClient() == nil {
		return nil, ErrNotConfigured
	}
	if _, err := s.getCA(); err != nil {
		return nil, ErrNotConfigured
	}

	// Looked up BEFORE the certificate is parsed or verified, for the same
	// reason FinishInviteRegistration looks up first: an unauthenticated
	// caller posting an arbitrary certificate must not be able to burn, or
	// probe the state of, a token that was never theirs.
	entity, err := s.inviteStore.Lookup(inviteStoreContext(ctx), req.TenantID, req.Token)
	if err != nil {
		return nil, classifyInviteError(err)
	}
	ctx = bindInviteTenant(ctx, req.TenantID)
	userID, err := inviteUserID(entity)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil {
		return nil, &ErrPIVCertDecode{Reason: "no PEM block found"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, &ErrPIVCertDecode{Reason: err.Error()}
	}

	roots, err := s.caRootPool()
	if err != nil {
		return nil, err
	}
	if err := pivcert.VerifyChain(cert, roots, nil); err != nil {
		return nil, &ErrPIVCertRejected{Err: err}
	}

	// The certificate must name the invited account's tenant under the
	// rule and trust-domain pin PIV login applies (handlePIVLogin reads
	// qrdbsdk.TenantFromClientCert under the same pin): a certificate the
	// CA trusts but that names another tenant would be bound where login
	// never looks it up. Checked before anything is claimed or bound.
	certTenant, err := qrdbsdk.TenantFromClientCert(cert, s.SPIFFETrustDomain())
	if err != nil {
		return nil, &ErrPIVCertRejected{Err: err}
	}

	u, err := s.inviteUserClient().GetUser(ctx, req.TenantID, userID)
	if err != nil {
		return nil, ErrInviteUnusable
	}
	if u.Lifecycle != string(qrdbsdk.LifecyclePending) {
		return nil, ErrInviteUnusable
	}
	if certTenant != req.TenantID || (u.TenantID != "" && u.TenantID != req.TenantID) {
		return nil, &ErrPIVCertRejected{Err: errPIVCertTenantMismatch}
	}

	// Before anything is claimed or bound, the PIV activation takes the
	// account's first-credential claim, the one a WebAuthn invite finish
	// stores its passkey under: while a finish holds it (its passkey saved,
	// the account not yet active) or after it committed (its activation
	// then failed and only the WebAuthn resume, with its possession proof,
	// may finish), PIV is refused, binds nothing and leaves the invitation
	// to the WebAuthn finish (Codex round-1 P1).
	var claim xkmswebauthn.FirstCredentialClaim
	if wa := s.webAuthn(); wa != nil {
		claim, err = wa.ClaimInviteFirstCredential(ctx, xkmswebauthn.HandleFromUserID(userID))
		switch {
		case errors.Is(err, xkmswebauthn.ErrRegistrationRefused):
			return nil, ErrInviteUnusable
		case errors.Is(err, xkmswebauthn.ErrNotConfigured):
			// No WebAuthn ceremony can enrol this account: nothing to claim.
			claim = nil
		case err != nil:
			return nil, &ErrUserOperation{Operation: "claim invited user's first credential", Err: err}
		}
	}
	// The claim is committed before anything is redeemed or bound: a claim
	// whose lease ran out and that a WebAuthn finish recovered meanwhile
	// fails this commit, and the request is refused with nothing bound. The
	// committed claim keeps a lease until Finalize, so a process that exits
	// before the binding commits leaves a claim a later enrolment recovers.
	if claim != nil {
		if err := claim.Commit(context.WithoutCancel(ctx), nil); err != nil {
			if errors.Is(err, xkmswebauthn.ErrFirstCredentialClaimed) {
				return nil, ErrInviteUnusable
			}
			return nil, &ErrUserOperation{Operation: "commit invited user's first-credential claim", Err: err}
		}
	}
	// releaseClaim frees the claim when nothing was bound: a later
	// activation, by either method, may claim afresh.
	releaseClaim := func() {
		if claim != nil {
			_ = claim.Release(context.WithoutCancel(ctx))
		}
	}

	// Fence the first-credential claim
	// BEFORE the account goes active. A WebAuthn finish that recovered the
	// claim after its lease ran out may have committed a passkey under it;
	// fencing makes that passkey unreadable first, so no moment exists where
	// the account is active and the competing passkey can log in (Codex
	// round-5 P1). Release gives the claim back if the activation fails.
	if claim != nil {
		if err := claim.Fence(context.WithoutCancel(ctx)); err != nil {
			if errors.Is(err, xkmswebauthn.ErrFirstCredentialClaimed) {
				return nil, ErrInviteUnusable
			}
			return nil, &ErrUserOperation{Operation: "fence invited user's first-credential claim", Err: err}
		}
	}

	// The binding and the activation are one conditional commit: an
	// account that left pending after the check above (an administrator's
	// disable, or a concurrent activation of the same invitation) is refused
	// with nothing bound, so of concurrent requests only one binds. The
	// invitation is redeemed only after that commit, so a failed activation
	// leaves it redeemable.
	thumbprint := qrdbsdk.ComputeSPKIThumbprint(cert)
	if _, err := s.inviteUserClient().ActivateWithCertBinding(ctx, req.TenantID, userID, thumbprint, cert.NotAfter.Unix()); err != nil {
		// An error can mean the binding committed and its acknowledgement
		// was lost: the account is re-read before the claim is released, and
		// stays fenced while the outcome is unknown (Codex P1).
		committed, readErr := s.pivActivationCommitted(ctx, req.TenantID, userID, thumbprint)
		if readErr != nil {
			return nil, &ErrUserOperation{Operation: "activate invited user with piv certificate", Err: errors.Join(err, readErr)}
		}
		if !committed {
			releaseClaim()
			if notPending := (*accountNotPendingError)(nil); errors.As(err, &notPending) {
				return nil, ErrInviteUnusable
			}
			return nil, &ErrUserOperation{Operation: "activate invited user with piv certificate", Err: err}
		}
	}
	if claim != nil {
		err := claim.Finalize(context.WithoutCancel(ctx))
		if errors.Is(err, xkmswebauthn.ErrFirstCredentialClaimed) {
			// The fence's lease ran out before this activation committed: take back the claim a WebAuthn finish recovered, fencing its passkey.
			err = claim.Reclaim(context.WithoutCancel(ctx))
		}
		if err != nil {
			return nil, &ErrUserOperation{Operation: "finalize invited user's first-credential claim", Err: err}
		}
	}
	if _, err := s.inviteStore.Redeem(inviteStoreContext(ctx), req.TenantID, req.Token); err != nil {
		return nil, &ErrUserOperation{Operation: "redeem invite", Err: err}
	}
	return &transport.ActivateInvitePIVResponse{UserID: userID}, nil
}

// pivActivationCommitted re-reads the invited account after an
// ActivateWithCertBinding error and reports whether the activation
// committed regardless: the account is active and holds a binding for
// thumbprint. A read error leaves the outcome unknown.
func (s *XKMSService) pivActivationCommitted(ctx context.Context, tenantID string, userID uint64, thumbprint string) (bool, error) {
	u, err := s.inviteUserClient().GetUser(context.WithoutCancel(ctx), tenantID, userID)
	if err != nil {
		return false, err
	}
	if u.Lifecycle != string(qrdbsdk.LifecycleActive) {
		return false, nil
	}
	for _, b := range u.CertBindings {
		if b.Thumbprint == thumbprint {
			return true, nil
		}
	}
	return false, nil
}

// activateInviteUser transitions userID from pending to active, in a write
// conditional on the account still being pending when it commits: an
// account that left pending after the caller's check (an administrator's
// disable, for one) is refused and stays as it is.
//
// A failed write does not prove the state did not land: a commit whose
// response was lost reports failure on an account that IS now active.
// Refusing unconditionally on that outcome would leave a redeemable invite
// on an already-active account. So this reconciles before deciding: it
// re-reads the user and lets the persisted state settle it. Active means the
// write happened and the invite must still be redeemed by the caller; any
// other outcome (including a failed re-read) keeps the fail-closed refusal,
// which leaves the invitation intact and the account recoverable — mirrors
// go-quicbaas's ActivateFIDO2Finish / PIVActivator.Activate. The re-read
// follows only the guarded write, so it can never be what activates a
// disabled account.
func (s *XKMSService) activateInviteUser(ctx context.Context, tenantID string, userID uint64, enrolled []byte) error {
	active := string(qrdbsdk.LifecycleActive)
	_, err := s.inviteUserClient().ActivatePendingUser(ctx, tenantID, userID)
	if err == nil {
		return nil
	}
	notPending := (*accountNotPendingError)(nil)
	if enrolled != nil && errors.As(err, &notPending) {
		// A resume with this same passkey, still holding the claim, may have activated the account.
		held, hErr := s.webAuthn().InviteCredentialHeld(context.WithoutCancel(ctx), enrolled)
		if hErr != nil {
			return &ErrUserOperation{Operation: "read invite passkey claim", Err: hErr}
		}
		if held {
			u, gErr := s.inviteUserClient().GetUser(ctx, tenantID, userID)
			if gErr != nil || u == nil {
				// Inconclusive: the passkey still holds the claim and may be
				// what activated the account, so it stays.
				return &ErrUserOperation{Operation: "read invited user after refused activation", Err: errors.Join(err, gErr)}
			}
			if u.Lifecycle == active {
				return nil
			}
		}
		// Another activation won the account after this enrolment checked it pending: remove the passkey.
		if delErr := s.webAuthn().DeleteCredential(context.WithoutCancel(ctx), enrolled); delErr != nil {
			return &ErrUserOperation{Operation: "remove passkey of a refused invite activation", Err: delErr}
		}
		return ErrInviteUnusable
	}
	if enrolled != nil {
		// The first-credential claim decides the winner: a passkey no longer readable lost it.
		held, hErr := s.webAuthn().InviteCredentialHeld(context.WithoutCancel(ctx), enrolled)
		if hErr != nil {
			return &ErrUserOperation{Operation: "read invite passkey claim", Err: hErr}
		}
		if !held {
			if delErr := s.webAuthn().DeleteCredential(context.WithoutCancel(ctx), enrolled); delErr != nil && !errors.Is(delErr, xkmswebauthn.ErrCredentialNotFound) {
				return &ErrUserOperation{Operation: "remove passkey of a refused invite activation", Err: delErr}
			}
			return ErrInviteUnusable
		}
	}
	if u, gErr := s.inviteUserClient().GetUser(ctx, tenantID, userID); gErr == nil && u != nil && u.Lifecycle == active {
		return nil
	}
	if errors.Is(err, ErrInviteUnusable) || errors.As(err, &notPending) {
		return ErrInviteUnusable
	}
	return &ErrUserOperation{Operation: "activate invited user", Err: err}
}

// InviteUserClient is what the invite routes call on qrdb: they read the
// invited user and activate it. Both activations are conditional on the
// account still being pending when they commit, so an administrator's
// disable landing after the routes' pending check is never undone: an
// account that is no longer pending is refused with
// *qrdbuser.AccountNotPendingError and nothing is written.
type InviteUserClient interface {
	// GetUser reads a user by id within tenantID.
	GetUser(ctx context.Context, tenantID string, id uint64) (*qrdbtransport.User, error)
	// ActivatePendingUser moves a pending account in tenantID to active.
	ActivatePendingUser(ctx context.Context, tenantID string, userID uint64) (*qrdbtransport.User, error)
	// ActivateWithCertBinding binds a first certificate to a pending
	// account in tenantID holding no binding and activates it, in one
	// commit.
	ActivateWithCertBinding(ctx context.Context, tenantID string, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error)
}

// contextInviteUserClient is the shape of a user client that reads the
// tenant from ctx (the credentialed qrdb client and its test doubles).
type contextInviteUserClient interface {
	GetUser(ctx context.Context, id uint64) (*qrdbtransport.User, error)
	ActivatePendingUser(ctx context.Context, userID uint64) (*qrdbtransport.User, error)
	ActivateWithCertBinding(ctx context.Context, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error)
}

// contextInviteUsers adapts a contextInviteUserClient to InviteUserClient
// by binding the tenant on ctx.
type contextInviteUsers struct {
	users contextInviteUserClient
}

func (u contextInviteUsers) GetUser(ctx context.Context, tenantID string, id uint64) (*qrdbtransport.User, error) {
	return u.users.GetUser(bindInviteTenant(ctx, tenantID), id)
}

func (u contextInviteUsers) ActivatePendingUser(ctx context.Context, tenantID string, userID uint64) (*qrdbtransport.User, error) {
	return u.users.ActivatePendingUser(bindInviteTenant(ctx, tenantID), userID)
}

func (u contextInviteUsers) ActivateWithCertBinding(ctx context.Context, tenantID string, userID uint64, thumbprint string, notAfterUnix int64) (*qrdbtransport.User, error) {
	return u.users.ActivateWithCertBinding(bindInviteTenant(ctx, tenantID), userID, thumbprint, notAfterUnix)
}

// SetInviteUserClient wires the user client the invite routes use. The
// invite routes are public, so their request context carries no qrdb
// credentials: on an embedded node that enforces authentication, the user
// client SetUserClients wires (the datastore client's) is refused there
// with qrdb/auth: unauthenticated, which GetInvite reported as an unusable
// link (ruling 973 (2)). xkmsd and a host with an embedded node pass the
// node's user service (auth.NodeUserClient). The user an invite call acts
// on is the one the invite record names, never one the caller chooses.
func (s *XKMSService) SetInviteUserClient(users InviteUserClient) {
	if users == nil {
		s.inviteUsers.Store(nil)
		return
	}
	s.inviteUsers.Store(&inviteUserClientRef{client: users})
}

// inviteUserClientRef boxes an InviteUserClient so the interface value can
// be stored in an atomic.Pointer: the client is set once at composition
// while the invite routes may already be serving.
type inviteUserClientRef struct{ client InviteUserClient }

// inviteUserClient is SetInviteUserClient's client, or SetUserClients'
// when none is set; nil when neither is.
func (s *XKMSService) inviteUserClient() InviteUserClient {
	if ref := s.inviteUsers.Load(); ref != nil {
		return ref.client
	}
	// A plain qrdb user client has no conditional activation: the invite
	// routes stay unconfigured rather than activate unguarded.
	if users, ok := s.users.(contextInviteUserClient); ok {
		return contextInviteUsers{users: users}
	}
	return nil
}

// accountNotPendingError is go-qrdb's refusal to activate an account that is not pending.
type accountNotPendingError = qrdbuser.AccountNotPendingError

// bindInviteTenant binds the tenant an invite record was found in on ctx,
// once inviteStore.Lookup has validated it there. The invite routes are
// anonymous, so the embedded node's user service would otherwise route the
// invited user's by-ID reads and writes to the system tenant. An empty
// tenant leaves ctx unchanged.
func bindInviteTenant(ctx context.Context, tenantID string) context.Context {
	if tenantID == "" {
		return ctx
	}
	return qrdbsdk.ContextWithTenant(ctx, tenantID)
}

// inviteStoreContext is the context every invite store call runs on. The
// invitations live in system storage, written and read as the node's
// service principal, whatever tenant the invited account is in: the
// invite's tenant binding (bindInviteTenant), which the user operations of
// the same request need, must not reach it, or an RBAC-enforcing node
// refuses the call ("identity not in target tenant").
func inviteStoreContext(ctx context.Context) context.Context {
	return qrdbsdk.ContextWithTenant(ctx, qrdbsdk.SystemTenantID)
}

// ensureInviteTenantServed refuses invitation enrolment for an account
// outside the tenant the relying party serves (ruling 1029 B): the passkey
// login ceremony resolves accounts in that one tenant, so a passkey enrolled
// elsewhere could never sign in. An empty tenant on either side is the
// system tenant.
func (s *XKMSService) ensureInviteTenantServed(inviteTenant string) error {
	// A user store that names no tenant fails closed: it is never read as
	// the system tenant (ruling 1041 (1)).
	served, err := s.webAuthn().UserStoreTenant()
	if err != nil {
		return errors.Join(ErrInviteTenantNotServed, err)
	}
	if inviteTenant == "" {
		inviteTenant = qrdbsdk.SystemTenantID
	}
	if inviteTenant != served {
		return ErrInviteTenantNotServed
	}
	return nil
}

// caRootPool builds the trust-root pool PIV invite activation verifies
// against, from the CA's own published bundle — the same cross-signed root
// pool the ACME server and DANE publishing pipeline use (pkg/ca). There is
// no separate PIV-activation trust-anchor configuration surface: xkms owns
// exactly one CA trust pool.
func (s *XKMSService) caRootPool() (*x509.CertPool, error) {
	ca, err := s.getCA()
	if err != nil {
		return nil, ErrNotConfigured
	}
	bundle, err := ca.CABundle()
	if err != nil {
		return nil, &ErrUserOperation{Operation: "load CA bundle", Err: err}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(bundle) {
		return nil, &ErrUserOperation{Operation: "load CA bundle", Err: errCABundleEmpty}
	}
	return pool, nil
}

// errCABundleEmpty reports a CA bundle that parsed no certificates.
var errCABundleEmpty = errors.New("ca bundle contains no parsable certificates")

// errPIVCertTenantMismatch refuses a PIV invitation activation whose
// certificate names a tenant other than the invited account's.
var errPIVCertTenantMismatch = errors.New("certificate tenant is not the invited account's tenant")
