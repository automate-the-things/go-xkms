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

package webauthn

import (
	"context"

	"github.com/go-webauthn/webauthn/webauthn"
)

// UserStore is the interface applications implement for user persistence.
// This interface is intentionally minimal - applications bring their own user model.
type UserStore interface {
	// GetByID retrieves a user by their WebAuthn ID (user handle).
	// Returns ErrUserNotFound if the user does not exist.
	GetByID(ctx context.Context, userID []byte) (User, error)

	// GetByEmail retrieves a user by their email address.
	// Returns ErrUserNotFound if the user does not exist.
	GetByEmail(ctx context.Context, email string) (User, error)

	// GetByUsername retrieves a user by their username.
	// Returns ErrUserNotFound if the user does not exist.
	GetByUsername(ctx context.Context, username string) (User, error)

	// Create creates a new user with the given email and display name.
	// Returns the created user with its assigned ID.
	Create(ctx context.Context, email, displayName string) (User, error)

	// Save persists changes to an existing user (credentials, session data, etc.).
	Save(ctx context.Context, user User) error

	// Delete removes a user by their WebAuthn ID.
	// Returns ErrUserNotFound if the user does not exist.
	Delete(ctx context.Context, userID []byte) error

	// TenantID is the tenant the store resolves accounts in: the relying
	// party's served tenant. It must never be empty; an empty tenant is
	// refused (UserStoreTenantUnsetError), never read as the system tenant
	// (ruling 1041 (1)).
	TenantID() string
}

// SessionCleaner is implemented by session stores that keep expired
// sessions until they are swept. SweepSessions drives it.
type SessionCleaner interface {
	// Cleanup removes expired sessions and returns how many it removed.
	Cleanup() int
}

// SessionStore manages temporary WebAuthn session data during registration
// and authentication ceremonies. Sessions are typically short-lived (60-120 seconds).
type SessionStore interface {
	// Save stores session data and returns a session ID.
	// The session ID should be returned to the client for the finish operation.
	Save(ctx context.Context, data *webauthn.SessionData) (string, error)

	// Get retrieves session data by its ID.
	// Returns ErrSessionNotFound if the session does not exist or has expired.
	Get(ctx context.Context, sessionID string) (*webauthn.SessionData, error)

	// Take atomically claims a session: it returns the session data AND
	// removes it in one indivisible operation, so exactly one caller can ever
	// observe a given session.
	//
	// A WebAuthn ceremony session is single-use. Finishing a ceremony must
	// claim it with Take BEFORE validating the authenticator response;
	// validating first and deleting afterwards leaves a window in which two
	// concurrent finish requests both validate against the same challenge and
	// both succeed. Authenticator sign counters do not close that window —
	// go-webauthn only raises CloneWarning, and passkeys commonly report a
	// counter of 0.
	//
	// Returns ErrSessionNotFound when no session was claimed (missing, or
	// already taken by a concurrent caller) and ErrSessionExpired when the
	// claimed session had aged out. An expired session is consumed all the
	// same, so it cannot be retried.
	//
	// Implementations that cannot make this atomic must not be used: a
	// non-atomic take is the defect this method exists to remove.
	Take(ctx context.Context, sessionID string) (*webauthn.SessionData, error)

	// Delete removes session data by its ID.
	// Use it to discard a session that was never claimed; a completed ceremony
	// consumes its session through Take instead.
	Delete(ctx context.Context, sessionID string) error
}

// CredentialStore manages WebAuthn credential persistence.
// Credentials are the public key records stored by the Relying Party.
type CredentialStore interface {
	// Save stores a new credential only if no credential with its ID exists,
	// with the check and the write as one atomic step in the backing store,
	// so that services sharing the store cannot both register one ID.
	// Every accepted registration passes through Save.
	// Returns ErrCredentialAlreadyExists if a credential with the same ID exists.
	Save(ctx context.Context, cred *Credential) error

	// GetByUserID retrieves all credentials for a user.
	// Returns an empty slice if the user has no credentials.
	GetByUserID(ctx context.Context, userID []byte) ([]*Credential, error)

	// GetByCredentialID retrieves a credential by its ID.
	// Returns ErrCredentialNotFound if the credential does not exist.
	GetByCredentialID(ctx context.Context, credID []byte) (*Credential, error)

	// Update updates an existing credential (e.g., sign counter, last used).
	// Returns ErrCredentialNotFound if the credential does not exist, and
	// ErrCredentialUpdateConflict if cred's sign counter is below the stored one.
	Update(ctx context.Context, cred *Credential) error

	// UpdateSignCount updates cred only while the stored sign counter still
	// equals checked, in one conditional write; otherwise it returns
	// ErrCredentialUpdateConflict and writes nothing.
	UpdateSignCount(ctx context.Context, cred *Credential, checked uint32) error

	// Delete removes a credential by its ID.
	// Returns ErrCredentialNotFound if the credential does not exist.
	Delete(ctx context.Context, credID []byte) error

	// DeleteByUserID removes all credentials for a user.
	DeleteByUserID(ctx context.Context, userID []byte) error

	// ClaimFirstCredential claims, for userID, the right to store the
	// account's first credential. The claim is a create-if-absent in the
	// shared store, so across sessions and replicas exactly one caller wins
	// it; every other caller gets ErrFirstCredentialClaimed and must store
	// nothing. The winner saves its credential and then calls Commit; if the
	// save fails it calls Release so a later attempt can claim again. A claim
	// that is neither committed nor released (the ceremony crashed) is
	// recovered by a later claimer once its lease has expired, provided the
	// account still has no credential. The committed claim stays in place
	// while the account holds credentials; removing its last credential
	// drops it.
	ClaimFirstCredential(ctx context.Context, userID []byte) (FirstCredentialClaim, error)
}

// firstCredentialClaimKey is the context key WithFirstCredentialClaim uses.
type firstCredentialClaimKey struct{}

// WithFirstCredentialClaim returns ctx carrying claim. The Service saves an
// account's first credential with CredentialStore.Save under such a ctx, so a
// decorator over the store keeps its Save side effects for claimed saves; the
// store that won the claim then persists through claim.Save, keeping the
// claim's fence. A store that persists credentials itself, instead of
// delegating Save, must do the same. A nil claim clears it.
func WithFirstCredentialClaim(ctx context.Context, claim FirstCredentialClaim) context.Context {
	return context.WithValue(ctx, firstCredentialClaimKey{}, claim)
}

// FirstCredentialClaimFrom returns the claim WithFirstCredentialClaim put in
// ctx, or nil.
func FirstCredentialClaimFrom(ctx context.Context) FirstCredentialClaim {
	claim, _ := ctx.Value(firstCredentialClaimKey{}).(FirstCredentialClaim)
	return claim
}

// FirstCredentialClaim is a won CredentialStore.ClaimFirstCredential.
type FirstCredentialClaim interface {
	// Save persists cred, the account's first credential, bound to this
	// claim: no read returns it until Commit succeeds, so a ceremony that
	// outlived its claim and crashed before Commit leaves no usable
	// credential.
	Save(ctx context.Context, cred *Credential) error
	// Commit makes the claim permanent once cred, the account's first
	// credential, is saved. If the claim was recovered by another ceremony
	// meanwhile (this one outlived the claim's lease), Commit removes cred
	// and returns ErrFirstCredentialClaimed: only the recoverer's credential
	// stays.
	Commit(ctx context.Context, cred *Credential) error
	// Finalize makes a claim committed without a credential permanent once
	// the activation it guards has committed; until then the claim is
	// recoverable after its lease. It returns ErrFirstCredentialClaimed when
	// another ceremony recovered the claim meanwhile.
	Finalize(ctx context.Context) error
	// Fence makes this claim the account's committed claim again, with a
	// fresh lease, before the activation it guards commits: a credential
	// another ceremony committed after recovering the claim stops being
	// readable before that activation publishes the account as active.
	// Release after Fence gives a displaced claim back.
	Fence(ctx context.Context) error
	// Reclaim makes this claim the account's final claim again after its
	// activation committed but Finalize found it recovered by another
	// ceremony: a credential that ceremony saved stops being readable.
	Reclaim(ctx context.Context) error
	// Release drops the claim after a failed save. It drops only this
	// claim, never one another ceremony recovered from it; a claim Fence
	// displaced is restored.
	Release(ctx context.Context) error
}

// JWTGenerator is an optional interface for generating tokens after
// successful registration or authentication. If not provided, the
// service returns the base64-encoded user ID.
type JWTGenerator interface {
	// GenerateToken creates a JWT or other token for the authenticated user.
	GenerateToken(ctx context.Context, user User) (string, error)
}

// TokenPairGenerator is an optional extension of JWTGenerator. Generators
// that implement it mint an access/refresh pair at ceremony completion, so
// browser and desktop sessions renew without a new hardware ceremony. The
// ceremony handlers detect it with a type assertion; plain JWTGenerator
// implementations keep working unchanged.
type TokenPairGenerator interface {
	JWTGenerator

	// GenerateTokenPair creates the access and refresh tokens for the
	// authenticated user.
	GenerateTokenPair(ctx context.Context, user User) (access, refresh string, err error)
}

// SessionDataWrapper wraps webauthn.SessionData with additional metadata.
type SessionDataWrapper struct {
	*webauthn.SessionData
	UserID []byte `json:"user_id,omitempty"`
}
