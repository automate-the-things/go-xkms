# WebAuthn Relying Party — CLI

> **Status: NORMATIVE** · Feature: `webauthn` · Repo: `go-xkms` · Last verified: 2026-12-27

The relying party is a server component and has **no CLI verbs of its own**.
What the CLI offers is the client side of its ceremonies. `xkmsctl user login`
and `xkmsctl user invite redeem` run the authenticator side through the
`HardwareAdapter` of `pkg/webauthn/client` (re-exported at
`sdk/go/webauthnclient`) and the server side through the SDK client — see
[`engineering.md`](engineering.md) §"The headless client".

## `xkmsctl fido2` is not a relying-party ceremony

`xkmsctl fido2 register` and `xkmsctl fido2 authenticate` talk to the local
authenticator only. They contact no relying party, enrol no passkey on the
server and return no session. Verb and flag detail:
[`../fido2-ctap2/cli.md`](../fido2-ctap2/cli.md).

## Enrolling a first passkey from `xkmsctl`

`xkmsctl user invite redeem <invite-link-or-token>` runs the invitation
registration ceremony against a local CTAP2 authenticator
(`cmd/xkmsctl/user_invite.go`). See
[`../user-onboarding/cli.md`](../user-onboarding/cli.md).

## Driving it headlessly from `xkey`

`xkey auth register` / `xkey auth login` run the same ceremonies with no browser
and no human, which is how agents and CI authenticate. See
[`go-xkey/docs/headless-webauthn/cli.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/headless-webauthn/cli.md).

## Logging in from `xkmsctl`

`xkmsctl user login` drives the full server-side WebAuthn authentication
ceremony against a local CTAP2 authenticator. An authenticator with a CTAP2
PIN set refuses it unless the request carries the PIN, resolved by
`resolvePINInput` (`cmd/xkmsctl/pin_input.go:81`), in the same
precedence order as the `xkey auth` verbs (`xkey`'s equivalent has no
`--pin` flag; see
[`go-xkey/docs/headless-webauthn/cli.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/headless-webauthn/cli.md)):

| Source | Precedence | Notes |
|---|---|---|
| `--pin-stdin` | 1 | reads the PIN from standard input; keeps it out of the process list |
| `XKMS_FIDO2_PIN` | 2 | environment variable |
| `--pin` | 3 | visible in `ps`; local development only |

```
printf '%s' "$PIN" | xkmsctl user login admin@example.com --pin-stdin \
  --origin https://kms.example.com:8443
```

Over the default unix socket there is no address to take the origin from, so
`--origin` is required there.

`xkmsctl user register` and `xkmsctl admin create --method fido2` drive no
local ceremony: they create the account and print a one-time activation
invitation (see [`../user-onboarding/cli.md`](../user-onboarding/cli.md)), so
neither takes `--pin*`, `--origin`, `--device`, `--timeout` or
`--user-verification`.

### The WebAuthn origin

`user login` binds a WebAuthn origin into the ceremony, and the local
authenticator refuses a server rpId that origin does not cover (the origin's
host, or a registrable-domain suffix of it). The origin is resolved by
`resolveWebAuthnOrigin` (`cmd/xkmsctl/webauthn_origin.go:44`): `--origin`
when given, otherwise the scheme and authority of an `http://` or `https://`
`--server`. The default Unix socket, `grpc(s)://` and `quic://` servers have no
web origin to derive, so over them `--origin` is required and the verb fails
before anything reaches the network. It must be one of the server's configured
`RPOrigins`.

```
xkmsctl user login admin@example.com --origin https://kms.example.com
xkmsctl --server https://kms.example.com:8443 user login admin@example.com   # origin https://kms.example.com:8443
```

The login key is the account's **email**, the key the server resolves the
account by. `user login <email>` refuses a value that is not a bare email
address (a username, or a display-name form such as
`Alice <alice@example.com>`) before anything reaches the network, so a typo is
reported locally rather than as a remote authentication failure. Surrounding
whitespace is trimmed.

`--tenant <id>` signs in to an account of that tenant. Without it the server
uses the tenant its `tenant_hosts` maps the request host to, else the system
tenant.

An authenticator with no PIN configured needs none — supply nothing. A missing
PIN is reported as missing input naming these sources, and a wrong PIN reports
the authenticator's remaining attempts before lockout. This is the
authenticator's PIN, unrelated to the PKCS#11 `XKMS_SO_PIN` / `XKMS_USER_PIN`.

## Managing credentials

Credential listing and user management are identity-plane verbs, not RP verbs:

```
xkmsctl user get alice
xkmsctl user list
```

Configuration of the relying party — `rp_id`, `rp_origins`,
`user_verification`, `attestation_preference`, `resident_key`,
`authenticator_attachment`, `allow_public_registration` — lives in the server's config file, documented in
[`engineering.md`](engineering.md) §Config. There is no CLI verb to change it,
deliberately: `rp_id` and `rp_origins` are security parameters, and a runtime flag
that could change them would be a way to re-anchor every credential.

## Parity coverage

`CommandDefinition` entries exist for `fido2-register`, `fido2-authenticate`,
`fido2-info`, `fido2-list-devices`, `fido2-wait-device` and `user-login` in
`test/integration/api/commands/commands.go`. All but `fido2-list-devices` are
skipped, because they need an authenticator. The relying party itself has no
verbs to define.
