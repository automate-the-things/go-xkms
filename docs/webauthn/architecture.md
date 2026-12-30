# WebAuthn Relying Party — Architecture

> **Status: NORMATIVE** · Feature: `webauthn` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

Passwords are the weakest credential in the stack, and every project in the
portfolio needs to authenticate someone. Written per project, that is five
relying-party implementations with five sets of origin-checking bugs.

`pkg/webauthn` is the **one** WebAuthn relying party in the portfolio. Every
binary in the stack reaches it through the QuicBaaS SDK re-export; nobody
implements a second one.

## Shape chosen: a service over three pluggable stores

`pkg/webauthn.Service` (`service.go:57`) holds the ceremony logic. Everything it
persists goes through three interfaces (`interfaces.go`), so the same relying
party runs against memory in tests and against go-qrdb in production:

```go
type UserStore interface {
	GetByID(ctx, userID []byte) (User, error)
	GetByEmail(ctx, email string) (User, error)
	GetByUsername(ctx, username string) (User, error)
	Create(ctx, email, displayName string) (User, error)
	Save(ctx, user User) error
	Delete(ctx, userID []byte) error
}

type SessionStore interface {
	Save(ctx, data *webauthn.SessionData) (string, error)
	Get(ctx, sessionID string) (*webauthn.SessionData, error)
	Take(ctx, sessionID string) (*webauthn.SessionData, error)
	Delete(ctx, sessionID string) error
}

type ScopedSessionStore interface {
	SessionStore
	SaveScoped(ctx, scope string, data *webauthn.SessionData) (string, error)
}

type CredentialStore interface {
	Save(ctx, cred *Credential) error
	GetByUserID(ctx, userID []byte) ([]*Credential, error)
	GetByCredentialID(ctx, credID []byte) (*Credential, error)
	Update(ctx, cred *Credential) error
	UpdateSignCount(ctx, cred *Credential, checked uint32) error
	Delete(ctx, credID []byte) error
	DeleteByUserID(ctx, userID []byte) error
}
```

Registration needs a `ScopedSessionStore`, which keeps the sessions of the
public, invitation and add-passkey ceremonies apart. With a plain
`SessionStore`, every registration ceremony fails with
`ErrRegistrationSessionsUnscoped`.

Token issuance is a fourth seam:

```go
type JWTGenerator interface {
	GenerateToken(ctx, user User) (string, error)
}
type TokenPairGenerator interface {
	JWTGenerator
	GenerateTokenPair(ctx, user User) (access, refresh string, err error)
}
```

`TokenPairGenerator` is detected with a **type assertion** by the ceremony
handlers, and a plain `JWTGenerator` still works. That is why `Service` has both
`FinishRegistration`/`FinishLogin` (single token) and
`FinishRegistrationPair`/`FinishLoginPair` (access + refresh): the pair variants
exist without forcing every embedder to supply refresh tokens.

Implementations shipped, one per interface: `qrdb_userstore.go` (users are
go-qrdb's, through `go-qrdb/sdk/go`), `credential_store.go` (credentials are
go-qrdb DAO entities on the DAO factory the composition root injects) and
`session_store.go` (sessions, in memory). When `LegacyDAOFactory` is set,
credentials kept there by an earlier release stay readable and removable, and
new ones go to the tenant store (`tenant_credential_store.go`). Tests run the same stores on a real
in-process DAO factory over a memory store.

Rejected alternatives:

- **One relying party per project.** Rejected — see the problem statement.
- **A hard dependency on go-qrdb for storage.** Rejected: the store interfaces
  keep the RP testable in memory and let a composer choose the backing store.
- **Baking token issuance in.** Rejected: JWT shape and lifetime are the
  composer's decision, so it is an interface.

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| RP ceremonies, policy | `pkg/webauthn` | go-xkms |
| HTTP ceremony handlers | `pkg/webauthn/http`, `pkg/api/rest` | go-xkms |
| Headless client ("browser") | `pkg/webauthn/client` | go-xkms |
| Mock authenticator | `pkg/webauthn/mock_authenticator.go` | go-xkms |
| Stores | `qrdb_userstore.go` over `go-qrdb/sdk/go`; `credential_store.go` on the injected `qrdbsdk.DAOFactory` | store is **go-qrdb's** |
| Credential-store decoration (composed host) | `rest.WebAuthnServiceParams.CredentialStoreDecorator` → `apimodule.WithWebAuthnCredentialStoreDecorator` | the **composing host** supplies it |
| The user identity itself | go-qrdb | **go-qrdb** |
| CTAP2 client talking to real hardware | `pkg/fido2` — [`../fido2-ctap2/`](../fido2-ctap2/architecture.md) | go-xkms |
| The FIDO2 auth *factor* | `pkg/factor/fido2` — [`../auth-factors/`](../auth-factors/architecture.md) | go-xkms |

This is capability row **"WebAuthn relying party" (tier 1)**; SDK access is
`Security().Auth()`.

## Data flow

```
registration (first passkey, unauthenticated):
  client → POST /api/v1/webauthn/registration/begin
             → Service.BeginRegistration(ctx, email, displayName)
               → refused (403 registration_refused) if the account already exists
               → SessionStore.Save   → sessionID
             ← CredentialCreation options

adding a passkey (session):
  client → POST /api/v1/webauthn/credentials/begin   (Authorization: Bearer …)
             → SessionAccountFromIdentity(auth.GetIdentity(ctx))
             → Service.BeginAddCredential(ctx, account)
               → SessionStore.Save   → sessionID
             ← CredentialCreation options, finished via registration/finish
  authenticator creates a credential (user gesture)
  client → POST /api/v1/webauthn/registration/finish
             → Service.FinishRegistration(ctx, sessionID, parsedResponse)
               → verify attestation, origin, challenge
               → CredentialStore.Save (refuses an ID already registered)
               → JWTGenerator / TokenPairGenerator
             ← token(s) + user

login:
  client → POST /api/v1/webauthn/login/begin   → Service.BeginLoginForEmail / BeginLoginForHandle
             (unknown account → decoy options; no email → BeginLogin(nil), discoverable)
  client → POST /api/v1/webauthn/login/finish  → Service.FinishLogin(...)
             → verify assertion, origin, challenge, signature counter
             → CredentialStore.Update (counter)
             ← token(s) + user
```

The `/sdk/...` route variants exist for programmatic clients that are not a
browser — the headless client in `pkg/webauthn/client` and the xkey virtual
authenticator drive those. Both lanes resolve the SAME `Service`, so the
`CredentialStore.Save` above is the one place a composing host can observe
every registration this relying party accepts, whichever lane served it —
that is what the credential-store decorator hooks
([engineering.md](engineering.md) §"Credential-store decoration").

## Trust boundaries

- **The WebAuthn ceremonies are unauthenticated because they *are* the
  authentication.** `GroupWebAuthn` routes are `RouteAuthPublic`, behind the
  login rate limiter — except `credentials/begin`, which is `RouteAuthSession`.
  An unauthenticated caller can enrol a first passkey ONLY for an account it
  creates itself in the same call (open self-registration,
  `Config.AllowPublicRegistration`); an account that already existed before
  the call is always refused, whether or not it holds a credential
  (go-xkms#1294). A provisioned account's first passkey activates through
  the invitation-redemption ceremony instead
  (`BeginInviteRegistration`/`FinishInviteRegistration` — see
  `../user-onboarding/architecture.md`, go-xkms#1294 part B).
- **The public routes do not reveal accounts.** Registration refusals are one
  error for "has a passkey", "unknown while sign-up is off" and "provisioned
  but not yet invited-in"; login begin answers an unknown account with decoy
  options; no user ID is returned before a successful login (go-xkms#1296).
- **Account standing gates every ceremony.** Login is refused unless the
  account's lifecycle is `active` and its permitted-auth-method policy allows
  `webauthn` — the qrdb record's own `Lifecycle` and `AuthMethods`, which the
  qrdb store carries onto the materialized user. Begin answers such an account
  with the decoy an unknown account gets; finish refuses a valid assertion
  with the same `verification_failed` as a wrong one; enrolment through either
  registration begin is refused with `registration_refused`. The reason goes
  to the server log only (go-xkms#1298).
- **A credential ID has one owner.** The stores refuse to create an ID that
  exists under any account, and an update cannot change the owner
  (go-xkms#1295).
- **`RPID` and `RPOrigins` are the security parameters.** The RP id binds a
  credential to a domain; the origin list is what a ceremony response is checked
  against. Getting either wrong is what turns WebAuthn into a redirect
  vulnerability. Neither is cosmetic.
- **`UserVerification`, `AttestationPreference`, `ResidentKeyRequirement` and
  `AuthenticatorAttachment` are policy**, applied at ceremony construction. They
  determine whether a PIN/biometric is required, whether attestation is checked,
  and whether the credential is discoverable.
- **`AllowPublicRegistration` is a `*bool` on purpose, and defaults closed** —
  unset means registration is disabled, matching the stack registration model
  (invite-only unless explicitly opened), while staying distinguishable from
  explicitly false so a composer's default and an operator's decision do not
  collide silently. Under a composed host the host-projected value is
  authoritative.
- **Signature counters are checked and updated.** A counter that does not
  advance is a cloned-authenticator signal: it is logged and audited, and the
  login proceeds. Refusing such a login is a relying-party policy decision this
  feature leaves open.

## What this feature deliberately does not do

- **It does not define users.** `UserStore` is an interface over go-qrdb's user
  model; go-xkms has no local user model.
- **It does not issue its own tokens.** JWT shape and lifetime come from the
  injected generator.
- **It does not talk to hardware.** Browser-side that is the platform's job;
  headless that is [`../fido2-ctap2/`](../fido2-ctap2/architecture.md).
- **It is not an OIDC provider.** OIDC lives above, in go-quicbaas and in the
  xkey OIDC client.
