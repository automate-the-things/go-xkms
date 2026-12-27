# User Onboarding (Enrollment Invitations) — CLI

> **Status: NORMATIVE** · Feature: `user-onboarding` · Repo: `go-xkms` · Last verified: 2026-12-27

## `xkmsctl user register <username> --email <address>`

Creates the account (it stays `LifecyclePending` until the invitation is redeemed)
and prints the one-time activation invitation. It does not drive a local
FIDO2 ceremony: an administrator cannot enroll a passkey on an
invitee's behalf, so enrolling the account's first credential is authorized
by the invitation, not by having just created the account.

```
$ xkmsctl user register alice --email alice@example.com --display-name "Alice"
No users exist. First user will be administrator.
Registering new user...
  Username: alice
  Display Name: Alice
  Role: admin

User created successfully; activation is pending.

Activation invitation (shown once — only its digest is stored):
  Token:      b64url-secret
  Link:       https://kms.example.com/ui/#/invite/acme/b64url-secret
  Expires:    2026-09-30T12:00:00Z

Send this link to the invitee, or redeem it yourself with
'xkmsctl user invite redeem' to enroll the first FIDO2 passkey or PIV
credential and activate the account.

Username: alice
Role: admin
```

The first user registered becomes administrator automatically, whatever
`--role` says. `--display-name` defaults to the username and `--role` to
`user`; `--role` takes a built-in role (`so`, `admin`, `operator`, `user`,
`auditor`) or a custom role the tenant holds.

With `--output json` the command prints a sequence of JSON documents, not one:
the progress messages, then the invitation (`invite_token`, `invite_url`,
`invite_expires_at`), then the summary (`success`, `username`, `display_name`,
`role`, `first_user`, `pending`).

The command drives no local authenticator, so it has no `--device`,
`--timeout`, `--user-verification`, `--pin`, `--pin-stdin` or `--origin` flag.
`xkmsctl user login` has them.

## `xkmsctl user login <email> --tenant <id>`

`--tenant` names the tenant whose accounts the login is scoped to
(go-xkms#2319). It is sent as `tenant_id` on both the begin and the finish
request, on every transport (`cmd/xkmsctl/user.go:1139`). Without it the
server uses its system tenant. A tenant that does not exist, or an account
that belongs to another tenant, fails the same way as a wrong assertion.

```sh
xkmsctl user login member@example.com --tenant tenant-b
```

## `xkmsctl admin create <username> --email <address>`

With the default `--method fido2` it creates the account pending, with the
admin role, and prints the invitation. With `--method mtls` the admin is created active, with no login key and
no invitation; `--cert-file` names its certificate.

```
$ xkmsctl admin create admin --email admin@example.com
Creating administrator account...
Username: admin
Display Name: admin

Administrator account created; activation is pending.

Activation invitation (shown once — only its digest is stored):
  Token:      b64url-secret
  ...
```

## `xkmsctl user invite redeem <invite-link-or-token>`

Redeems an activation invitation: it enrolls the invitee's first credential
and activates the account. It uses the transport `--server` names, and MCP does
not serve it. Over the default Unix socket and over gRPC the caller must be
authenticated and hold the invitation permissions
([api.md](api.md), "gRPC / Unix"). An invitee with no credential yet uses an
`https://` or `quic://` server, where the invitation routes are public.

Accepts either the full invitation link `xkmsctl user register` /
`xkmsctl admin create` printed (tenant and token both come from the link),
or a bare token with `--tenant-id`.

FIDO2 (the default, `--method fido2`) drives the local CTAP2 security key
through the registration ceremony, the same way `xkmsctl user login` drives
it through authentication:

```
$ xkmsctl user invite redeem "https://kms.example.com/ui/#/invite/acme/b64url-secret"
Invitation for alice@example.com (expires 2026-09-30T12:00:00Z)

Please touch your security key to activate the account...
Account activated.
User ID: 42
```

PIV (`--method piv`) activates the account with a PIV certificate instead of
a local FIDO2 ceremony — provide `--piv-cert-file` with the certificate PEM
to present:

```
$ xkmsctl user invite redeem b64url-secret --tenant-id acme \
    --method piv --piv-cert-file piv-cert.pem
Invitation for alice@example.com (expires 2026-09-30T12:00:00Z)
Account activated.
User ID: 42
```

Flags: `--tenant-id`, `--method` (`fido2` or `piv`), `--device`,
`--user-verification`, `--timeout`, `--piv-cert-file`, plus the same
`--pin`/`--pin-stdin` and `--origin` flags `xkmsctl user login` uses for its
FIDO2 ceremony. The PIN can also come from `XKMS_FIDO2_PIN`. `--origin`
defaults to the origin of an `http://` or `https://` `--server`; with any other
transport the FIDO2 method needs it. `--timeout` defaults to 30 seconds.

An invalid, expired, already-redeemed, or wrong-tenant invitation, and a
token that simply does not exist, all fail the same opaque way — the CLI
reports the same error for all four, matching every other transport
(`docs/user-onboarding/architecture.md`).
