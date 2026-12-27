# WebAuthn Relying Party — User Guide

> **Status: NORMATIVE** · Feature: `webauthn` · Repo: `go-xkms` · Last verified: 2026-12-27

## What this is

The server side of "sign in with your security key". You do not run it directly
— it is part of `xkmsd`. This page is for the person configuring it and for the
person whose login is failing.

## Prerequisites

- `xkmsd` with WebAuthn configured (without it, the routes are not registered
  at all and you get 404, not an error message).
- A token issuer configured, or the session routes are likewise absent.
- An authenticator: a hardware security key, a platform authenticator, or an
  xkey acting as one.

## Configuring it: the two settings that matter

```yaml
webauthn:
  enabled: true
  rp_id: kms.example.com
  rp_display_name: Example KMS
  rp_origins:
    - https://kms.example.com:8443
  user_verification: required
  attestation_preference: direct
  resident_key: preferred
  authenticator_attachment: cross-platform
  allow_public_registration: false
```

**`rp_id`** binds every credential to a domain. Pick it once and never change it —
changing it does not migrate credentials, it invalidates all of them, and every
user re-enrols.

**`rp_origins`** is the list a ceremony response is checked against. It must
contain the exact origin your users' browsers send, scheme and port included.
This is the setting people get wrong, and the symptom is "registration works,
login always fails" or vice versa. When it is omitted, the list is
`https://<rp_id>`, with no port.

`rp_display_name` defaults to the RP ID. A ceremony times out after 60 seconds;
there is no key for it.

The rest are policy:

- `user_verification: required` forces a PIN or biometric, not just a touch.
  The default is `preferred`.
- `attestation_preference: direct` lets the server see which authenticator
  model was used; `none`, the default, does not.
- `resident_key` controls whether the credential is discoverable — needed for
  usernameless login. The default is `preferred`.
- `authenticator_attachment: platform` restricts to built-in authenticators,
  `cross-platform` to removable keys.
- `allow_public_registration` decides whether an unknown email may create an
  account through this endpoint. **Unset means no**: registration is
  invite-only by default, matching the stack-wide registration model
  (`iam.self_service_registration.enabled`, default off). To open
  self-service sign-up, set it to `true` explicitly. This setting does not
  affect accounts an administrator already provisioned: those enrol their
  first passkey through the separate invitation-redemption ceremony (see
  `../user-onboarding/user.md`), never through this endpoint — an
  already-existing account is always answered `403 registration_refused`
  here, whether or not it holds a credential (go-xkms#1294 part B).

  When xkms runs embedded as a ServiceModule under go-quicbaas, the host's
  registration flag is authoritative: the host projects its decision into
  this field, and a value set only in the xkms config is not consulted.

  With the key omitted, unknown emails are refused; set
  `allow_public_registration: true` to accept them.

## Registering and signing in

From the CLI, against a real key. The first command enrols an account's first
passkey from its invitation (see
[`../user-onboarding/user.md`](../user-onboarding/user.md)), the second signs
in:

```
xkmsctl --server https://kms.example.com:8443 user invite redeem <invite-link>
xkmsctl --server https://kms.example.com:8443 user login alice@example.com --tenant <tenant-id>
```

`--tenant` names the tenant the account belongs to. Leave it out only when the
account is in the system tenant, or when `tenant_hosts` maps the server's host
name to the account's tenant. A login without it goes to the system tenant on a
host that is not mapped.

`xkmsctl fido2 register` and `xkmsctl fido2 authenticate` do not sign you in.
They work on the key alone and never contact the server; see
[`../fido2-ctap2/user.md`](../fido2-ctap2/user.md).

Headlessly, which is how agents and CI do it:

```
xkey auth register --server https://kms.example.com:8443 --email alice@example.com
xkey auth login --server https://kms.example.com:8443 --email alice@example.com
```

The unauthenticated registration begin enrols an account's **first** passkey
only. To add a second passkey, sign in first and start the ceremony from your
session: `POST /api/v1/webauthn/credentials/begin` with your bearer token
(`auth.webAuthnAddCredentialBegin()` in the TypeScript SDK), then finish with
`registration/finish` as usual. The passkey always goes to the account you are
signed in as. Running `xkey auth register` again for an account that already
has a passkey is refused with 403.

Check who you are:

```
xkmsctl user get alice
```

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| 404 on every WebAuthn route | WebAuthn is not configured on this server | server-side configuration |
| login and refresh routes missing | no token issuer configured | server-side configuration |
| "registration succeeded, login always fails" | the login origin is not in `rp_origins` | add the exact origin, with scheme and port |
| every credential stopped working at once | `rp_id` changed | change it back, or accept that everyone re-enrols |
| the authenticator never prompts | `user_verification` or `authenticator_attachment` excludes it | relax the policy, or use a matching authenticator |
| 401 with no detail | intentional — the server does not tell clients why | read the server log; it has the real reason |
| 429 | login rate limiter | back off |
| server log warns "the authenticator may be cloned" and the audit log has `auth.webauthn.clone_warning` | the credential's signature counter did not advance — a restored backup, or a copied key | the login was allowed; investigate the credential, and delete it if you cannot account for the copy |
| 429 for every user behind one load balancer | the limiter sees the balancer as the client | list the balancer in `server.trusted_proxies` |
| 503 `session_limit` on begin | too many ceremonies were begun and not finished | retry shortly; abandoned sessions expire within about three minutes |
| 413 | request body over 1 MiB | a ceremony body is a few KiB; check the client |
| 403 `registration_refused` on registration begin | the account already exists, with or without a passkey, or sign-up is closed and there is no such account; the server does not say which | sign in and add the passkey from your session, or ask an administrator to provision the account |
| 409 `credential_exists` on registration finish | that authenticator's credential is already registered | use a different authenticator, or remove the old registration first |
| a user with a working passkey gets 401 at login finish, or 403 `registration_refused` enrolling one | the account is not `active` (pending, suspended, locked, disabled), or its permitted auth methods exclude `webauthn`; the server log says "ceremony refused for account not in good standing" with the reason | re-activate the account, or add `webauthn` to its auth methods |
| login begin succeeds for an email with no account | intentional: the server answers with decoy options so it cannot be used to discover accounts | check the email; the ceremony will fail at the authenticator or at finish |

The uniform, detail-free 401 is deliberate: distinguishable failures would let
anyone enumerate users and probe which authenticator each holds. When you are
debugging, the server log is where the answer is.

## Where to go next

- Talking to the authenticator directly: [`../fido2-ctap2/user.md`](../fido2-ctap2/user.md)
- How WebAuthn becomes an authentication factor: [`../auth-factors/user.md`](../auth-factors/user.md)
- Logging in with no browser and no human: [`go-xkey/docs/headless-webauthn/user.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/headless-webauthn/user.md)
