// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package auth

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// SubjectKindMetadataKey is the Identity.Metadata key -- and, once minted,
// the refresh-token claim (pkg/auth/token addIdentityClaims / claims["sub_kind"]
// via identityFromClaims) -- naming which encoding an identity's Subject
// uses. Every login path that mints a token pair must set it explicitly.
//
// The encoding used to be inferred: QRDBUserResolver.lookup tried
// GetUserByUsername first and, on not-found, fell back to decoding Subject
// as a WebAuthn handle. That let a DELETED mTLS/PIV user whose username
// happened to also be a valid base64url-encoded 8-byte value resolve to
// WHICHEVER OTHER live account that value decodes to -- identity confusion
// and a privilege escalation, and exactly the failure mode this issue exists
// to close (go-xkms#1297 review). The kind is now declared by the login flow
// that minted the token, never guessed from the shape of the subject.
const SubjectKindMetadataKey = "sub_kind"

const (
	// SubjectKindUsername marks a Subject as a qrdb username: mTLS and PIV
	// logins (MTLSAuthenticator.userIdentity, pkg/api/rest handlePIVLogin,
	// which serves both).
	SubjectKindUsername = "username"

	// SubjectKindUserHandle marks a Subject as the base64url, unpadded,
	// big-endian 8-byte qrdb user id a WebAuthn passkey login stamps
	// (pkg/api/rest WebAuthnTokenAdapter.identityFor, encoding
	// pkg/webauthn.HandleFromUserID).
	SubjectKindUserHandle = "user_handle"
)

// QRDBUserResolver re-resolves the CURRENT state of the user behind a
// refresh token at refresh time, straight from the qrdb user client -- the
// same source MTLSAuthenticator.userIdentity reads for an mTLS login
// (go-xkms#1297). It satisfies pkg/auth/token's UserResolver interface
// structurally: that package already imports this one, so the reverse
// import would cycle, and the interface is implemented here rather than
// declared.
type QRDBUserResolver struct {
	users qrdbtransport.UserClient
}

// NewQRDBUserResolver wires the qrdb user client into a QRDBUserResolver.
func NewQRDBUserResolver(users qrdbtransport.UserClient) *QRDBUserResolver {
	return &QRDBUserResolver{users: users}
}

// ResolveUser looks up the CURRENT qrdb record for id.Subject, resolved
// strictly under the encoding id.Metadata[SubjectKindMetadataKey] declares,
// and returns a fresh identity carrying the account's current roles and
// metadata. Refusal is *RefreshSubjectKindError when that metadata is
// missing or not one of SubjectKindUsername/SubjectKindUserHandle (pre-
// release: a token minted before this field existed simply fails refresh),
// ErrUserDisabled for an account whose Lifecycle is not
// qrdbsdk.LifecycleActive, ErrRefreshSubjectNotFound when the subject does
// not resolve under its declared kind, and *RefreshUserLookupError when the
// qrdb user client cannot currently answer -- fail closed, exactly as
// MTLSAuthenticator.userIdentity does when its own UserStore errs: an
// outage must never read as a resolved, current, still-active account.
func (r *QRDBUserResolver) ResolveUser(ctx context.Context, id *Identity) (*Identity, error) {
	if id == nil || id.Subject == "" {
		return nil, ErrRefreshSubjectNotFound
	}

	u, err := r.lookup(ctx, id)
	if err != nil {
		return nil, err
	}
	if u.Lifecycle != string(qrdbsdk.LifecycleActive) {
		return nil, ErrUserDisabled
	}

	fresh := &Identity{
		Subject:  id.Subject,
		TenantID: u.TenantID,
		Metadata: make(map[string]string, len(id.Metadata)+2),
	}
	for k, v := range id.Metadata {
		fresh.Metadata[k] = v
	}
	if len(u.RoleIDs) > 0 {
		fresh.Roles = append([]string(nil), u.RoleIDs...)
	}
	fresh.Metadata["username"] = u.Username
	fresh.Metadata["display_name"] = u.Name
	if u.Email != "" {
		fresh.Metadata["email"] = u.Email
	} else {
		delete(fresh.Metadata, "email")
	}
	return fresh, nil
}

// lookup resolves the qrdb user record behind id.Subject, strictly under
// its declared SubjectKindMetadataKey. It never tries the other encoding:
// a subject declared "username" is looked up ONLY by GetUserByUsername, and
// a not-found there is refused outright, never reinterpreted as a user
// handle that might happen to decode to a different, live account.
func (r *QRDBUserResolver) lookup(ctx context.Context, id *Identity) (*qrdbtransport.User, error) {
	var notFound *qrdbsdk.UserNotFoundError

	switch id.Metadata[SubjectKindMetadataKey] {
	case SubjectKindUsername:
		u, err := r.users.GetUserByUsername(ctx, id.TenantID, id.Subject)
		if err != nil {
			if errors.As(err, &notFound) {
				return nil, ErrRefreshSubjectNotFound
			}
			return nil, &RefreshUserLookupError{Err: err}
		}
		return u, nil

	case SubjectKindUserHandle:
		uid, ok := decodeWebAuthnHandle(id.Subject)
		if !ok {
			return nil, ErrRefreshSubjectNotFound
		}
		u, err := r.users.GetUser(ctx, uid)
		if err != nil {
			if errors.As(err, &notFound) {
				return nil, ErrRefreshSubjectNotFound
			}
			return nil, &RefreshUserLookupError{Err: err}
		}
		return u, nil

	default:
		return nil, &RefreshSubjectKindError{Kind: id.Metadata[SubjectKindMetadataKey]}
	}
}

// decodeWebAuthnHandle decodes a refresh-token subject as the base64url,
// unpadded, big-endian 8-byte qrdb user handle a WebAuthn login stamps
// (pkg/webauthn.HandleFromUserID), reporting ok=false for anything else.
// refreshUserResolver is the method set of pkg/auth/token's UserResolver,
// declared here because pkg/auth/token imports this package.
type refreshUserResolver interface {
	ResolveUser(ctx context.Context, id *Identity) (*Identity, error)
}

// TenantUserResolver routes a refresh re-check by the verified token's
// tenant (go-xkms#2319): a subject of the system tenant goes to the system
// resolver, a subject of any other tenant is re-resolved through that
// tenant's confined user client (CeremonyUsers), so a tenant browser
// login can refresh on a node whose service principal may not read other
// tenants' users. Lifecycle checks are QRDBUserResolver's, and a user the
// client returns from another tenant is refused as not found.
type TenantUserResolver struct {
	systemTenant string
	system       refreshUserResolver
	tenantUsers  func(tenantID string) qrdbtransport.UserClient
	admit        func(ctx context.Context, tenantID string) (bool, error)
	// admitSystem applies admit to the system tenant too: it is an
	// ordinary tenant (a host's configured default login tenant).
	admitSystem bool
}

// NewTenantUserResolver builds a TenantUserResolver. tenantUsers returning
// nil for a tenant leaves that tenant on system.
func NewTenantUserResolver(systemTenant string, system refreshUserResolver, tenantUsers func(tenantID string) qrdbtransport.UserClient) *TenantUserResolver {
	return &TenantUserResolver{systemTenant: systemTenant, system: system, tenantUsers: tenantUsers}
}

// WithTenantAdmission makes every refresh of a non-system tenant's token
// first ask admit whether that tenant is still admitted (it exists and is
// not deleted). A tenant admit refuses ends its sessions with
// ErrRefreshSubjectNotFound; an admit error fails the refresh closed.
func (r *TenantUserResolver) WithTenantAdmission(admit func(ctx context.Context, tenantID string) (bool, error)) *TenantUserResolver {
	r.admit = admit
	return r
}

// WithSystemAdmission makes the admission check of WithTenantAdmission
// cover the system tenant as well (and an empty tenant, which names it):
// set it when the system tenant is an ordinary tenant, as a host's
// configured default login tenant is, so suspending it ends its refreshes.
func (r *TenantUserResolver) WithSystemAdmission(on bool) *TenantUserResolver {
	r.admitSystem = on
	return r
}

// ResolveUser re-checks id through the resolver its tenant selects.
func (r *TenantUserResolver) ResolveUser(ctx context.Context, id *Identity) (*Identity, error) {
	if id != nil && r.admit != nil && (r.admitSystem || r.effectiveTenant(id.TenantID) != r.systemTenant) {
		admitted, err := r.admit(ctx, r.effectiveTenant(id.TenantID))
		if err != nil {
			return nil, err
		}
		if !admitted {
			return nil, ErrRefreshSubjectNotFound
		}
	}
	if id != nil && id.TenantID != "" && id.TenantID != r.systemTenant && r.tenantUsers != nil {
		if users := r.tenantUsers(id.TenantID); users != nil {
			fresh, err := NewQRDBUserResolver(users).ResolveUser(ctx, id)
			return r.sameTenant(id, fresh, err)
		}
	}
	fresh, err := r.system.ResolveUser(ctx, id)
	return r.sameTenant(id, fresh, err)
}

// sameTenant passes through the identity a resolver returned for claim only
// when it belongs to the claim's tenant (an empty tenant on either side is
// the system tenant). Every resolver path runs through it, the system
// fallback included, so a lookup that resolves a subject to another
// tenant's account refuses the refresh before rotation instead of minting
// the successor for that account's tenant and roles.
func (r *TenantUserResolver) sameTenant(claim *Identity, fresh *Identity, err error) (*Identity, error) {
	if err != nil {
		return nil, err
	}
	if claim == nil || fresh == nil {
		return fresh, nil
	}
	if r.effectiveTenant(fresh.TenantID) != r.effectiveTenant(claim.TenantID) {
		return nil, ErrRefreshSubjectNotFound
	}
	return fresh, nil
}

// effectiveTenant reads an empty tenant as the system tenant.
func (r *TenantUserResolver) effectiveTenant(tenantID string) string {
	if tenantID == "" {
		return r.systemTenant
	}
	return tenantID
}

func decodeWebAuthnHandle(subject string) (id uint64, ok bool) {
	raw, err := base64.RawURLEncoding.DecodeString(subject)
	if err != nil || len(raw) != 8 {
		return 0, false
	}
	return binary.BigEndian.Uint64(raw), true
}
