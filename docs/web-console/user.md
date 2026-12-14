# Web Console — User Guide

> **Status: NORMATIVE** · Feature: `web-console` · Repo: `go-xkms` · Last verified: 2026-10-12

## What it is

A browser-based management console for a running `xkmsd`, and a desktop
app (`xkms-console`) that either points at a remote `xkmsd` or boots a
complete local KMS in-process. Login is passwordless: a passkey (WebAuthn)
or a PIV/mTLS client certificate — there is no password.

## Server-hosted: the common case

```sh
xkmsd init              # provisions CA + admin mTLS + an encrypted barrier
xkmsd -c /etc/xkms/xkmsd.yaml
```

Browse to `https://<host>:8443/ui/`. Sign in with a passkey (enroll one
first through the Register screen or `xkmsctl`) or a PIV/mTLS client
certificate.

**Invite links.** Creating a user (`POST /api/v1/users`) mints a single-use
link `<public base URL>/#/invite/<tenant>/<token>`
(`pkg/xkms/servicer_invite.go` `buildInviteURL`). Opening it shows the
Accept your invitation screen (`web/app/src/views/InviteView.svelte`): the
tenant, the invited address and a Register passkey button. The passkey is
bound to the invite (`/api/v1/invites/<tenant>/<token>/fido2/begin` and
`/finish`), then the console signs the new user in with it. A link that is
unknown, expired or already used reads "This invite link is not valid". With
`webauthn.enabled` off the screen says so and starts no ceremony. The base
URL must point at the console mount, e.g. `https://<host>:8443/ui`.

For local development, `xkmsd -c configs/xkmsd-local.yaml` needs no flags:
that config already turns on TLS with a CA-minted certificate,
`auth.type: adaptive` (anonymous only until the first user is provisioned,
enforced after), and an encrypted barrier with a development passphrase
that auto-unseals at boot.

**Prerequisites for the UI to actually be served:**

- The `xkmsd` binary must not be built with the `noui` tag. Every default
  build embeds the console; a `noui` build (`make build-server-noui`)
  serves the API only — the embed stub reports no UI, the mount is skipped
  and `/ui/` answers 404.
- `protocols.rest: true` and a free REST port (default `8443`).
- `ui.enabled` is true by default; nothing to set unless you want it off.

```sh
curl -sk https://localhost:8443/api/v1/capabilities
# {"version":"...","webauthn_enabled":true,"piv_login_enabled":false,"ui_enabled":true}

curl -sko /dev/null -w '%{http_code}\n' https://localhost:8443/ui/   # 200
```

The startup log line `mounted SPA web UI prefix=/ui/` confirms the mount
(`pkg/webui/spa.go:109`).

## Configuration

```yaml
ui:
  enabled: true          # omitted means enabled; only an explicit false turns it off
  path_prefix: "/ui/"    # empty selects /ui/
  redirect_root: false   # true redirects GET / to the UI prefix

cors:                    # only for a browser served cross-origin; same-origin needs none
  enabled: false
  allowed_origins: []    # exact scheme://host[:port] origins
  allow_credentials: false
  max_age_seconds: 3600  # <= 0 selects 3600

auth:
  piv_login:             # POST /api/v1/auth/login/piv
    enabled: false       # needs tls.client_auth to request client certs
    trusted_issuers: []  # optional issuer-DN allowlist (exact match)
    attestation_roots: /etc/xkms/piv-attestation-root.pem  # required unless allow_unattested
    attestation_intermediates: []
    allow_unattested: false  # true accepts unattested keys; token records attest_level "unattested"; not with attestation_roots
  session:
    access_token_ttl: "15m"
    refresh_token_ttl: "8h"
    login_rate_per_min: 10   # 0 selects 10
```

Source: `UIConfig` (`pkg/config/config.go:612`), `CORSConfig`
(`pkg/config/config.go:594`), `PIVLoginConfig` (`pkg/config/config.go:451`),
`SessionConfig` (`pkg/config/config.go:479`). Startup refuses
`attestation_roots` together with `allow_unattested`
(`pkg/config/config.go:1651`).

Every token's `kid` header is the SPKI key ID of the signing key ([WebAuthn API](../webauthn/api.md#publishing-the-session-signing-key-jwks)).

## If the daemon refuses to start

`xkmsd` is secure-by-default: it refuses to start when encryption-at-rest
(the barrier), TLS, authentication, or a CA is missing — those controls are
required by FedRAMP/PCI-DSS/HIPAA — and the UI never comes up in that case.
The log names the exact gap, for example:

```
gaps: ["encryption-at-rest disabled (barrier.enabled=false): data is stored in plaintext",
       "authentication disabled (auth.enabled=false): access is anonymous"]
```

Fix the named control (or run `xkmsd init` to provision it); there is no
flag to force past the gate. Each gap maps to a config section:
`barrier.enabled`, `auth.enabled`/`auth.type`, `tls.enabled`, the `ca` block.

## Desktop app

The desktop app is built in [automate-the-things/xkms-console](https://github.com/automate-the-things/xkms-console); build
[`web/desktop`](https://github.com/automate-the-things/xkms-console/tree/main/web/desktop) there.

**Remote mode** — manage an existing `xkmsd`:

```sh
XKMS_DESKTOP_MODE=remote XKMS_SERVER_URL=https://kms.example.com:8443 ./xkms-console
```

Leaving `XKMS_SERVER_URL` unset falls back to the first saved bookmark
(managed from inside the running app).

**Standalone mode** — a complete local KMS, no separate daemon:

```sh
XKMS_DESKTOP_MODE=standalone XKMS_CONFIG=/etc/xkms/xkmsd.yaml ./xkms-console
```

This boots the real server engine in-process on a loopback-only listener
with a bearer token generated fresh for that launch — it is off-box
unreachable by construction, not by configuration. Close the app and the
token, and the engine, are gone.

## What you can do from the console

The full nav map is below; broad strokes: key lifecycle (generate/rotate/delete/sign/verify/encrypt/decrypt/
wrap/derive/transfer/attest), certificates and CA issuance/revocation/CRL,
PIN and PIV slot inspection, stored SSH keys
(no terminal — see below), the password vault, platform secrets, users and
tenants. The dashboard shows whether the deployment is clustered.

### Navigation

The sidebar has eight places; opening one shows its screens. A place whose
screens are all hidden for the signed-in identity is not shown.

| Place | Screen | Route |
|---|---|---|
| Overview | Dashboard, Trust Bundle, System Health | `#/dashboard`, `#/trust/bundle`, `#/system/health` |
| Keys | FROST Key Import, Keys, Key Versions, FROST, Seal, Key Safety, OTA Image Keys, Random & Hash, Key Access Policy, Rotation Policy, Key Metadata, HMAC, Rewrap, Data Keys, Batch Crypto, Public Keys, Key Lifecycle, Image signing keys | `#/frost/import`, `#/keys`, `#/keys/versions`, `#/frost`, `#/seal`, `#/keys/safety`, `#/keys/ota`, `#/tools/crypto`, `#/keys/access-policy`, `#/keys/rotation-policy`, `#/keys/metadata`, `#/keys/hmac`, `#/keys/rewrap`, `#/keys/data-keys`, `#/keys/batch`, `#/keys/public-key`, `#/keys/lifecycle`, `#/signing-keys` |
| Certificates | Certificate Binding, Certificates, Import Certificate, Certificate Authority, TCG Certificates, Trust Roots | `#/users/cert-bindings`, `#/certs`, `#/certs/import`, `#/ca`, `#/ca/tcg`, `#/trust/roots` |
| Devices | TPM Policies, TPM Policy Detail, TPM Key Policy | `#/tpm/policies`, `#/tpm/policies/detail`, `#/tpm/key-policy` |
| Secrets | Passwords, Password Access Mode, Platform Secrets, Secret Names, OIDC Credentials | `#/passwords`, `#/passwords/access-mode`, `#/platform`, `#/platform/secrets`, `#/oidc/credentials` |
| SSH | SSH, SSH Trust, SSH Sign, SSH Key Import | `#/ssh`, `#/ssh/trust`, `#/ssh/sign`, `#/ssh/import` |
| Access | Tenant Quotas, Users, Add Passkey, User Detail, Tenants, Tenant TPM, Tenant Detail | `#/tenants/quotas`, `#/users`, `#/account/passkeys`, `#/users/<id>[/<tab>]`, `#/tenants`, `#/tenants/tpm`, `#/tenants/<id>[/<tab>]` |
| System | Backends, Backend Diagnostics, PIN, PIN Setup, PIV, PIV Slots, Boot Credentials, Bootstrap Keys, Settings, Tenant Entitlements | `#/backends`, `#/backends/diagnostics`, `#/pin`, `#/pin/setup`, `#/piv`, `#/piv/slots`, `#/credentials/boot`, `#/bootstrap/keys`, `#/settings`, `#/tenants/entitlements` |

Every nav entry is gated twice: an RBAC gate hides an entry the identity
has no permission for, and a capability gate hides one the deployment never
wired. A screen serving several operations (HMAC: sign or verify; Batch
Crypto: encrypt or decrypt; Key Lifecycle: enable/disable or revoke) shows
for any one of them and disables the controls the identity lacks. Hiding is a convenience — the server's own RBAC decorators are the
enforcement authority, and any view you reach anyway (a stale link, a typed
hash route) still renders the 403 it gets back.

A screen whose subsystem this server does not run (CA, SSH, tenants,
passwords, Add Passkey without WebAuthn) never calls a route that would
answer 501: reached by a link or a typed hash route, it shows what is off and
the setting to turn on (for example "Add a ca: section to xkmsd.yaml and
restart xkmsd.") instead of the screen. The sign-in and enrolment screens do
the same for passkeys and certificates, naming `webauthn.enabled` and
`auth.piv_login.enabled`.

Cluster membership and status, and per-user auth factors, are go-qrdb's
services and have no console page: use `xkmsctl cluster` and
`xkmsctl auth factor`.

## Things the console deliberately does not do

- **No SSH terminal.** The SSH screen manages stored keys only; `xkmsd`
  never dials out and proxies a shell on any transport. Use the **xkey**
  desktop client against this server as a backend for an interactive
  session — the terminal runs on your machine and the private key never
  leaves the vault.
- **No FROST signing rounds.** Generate, list, delete threshold keys and
  verify finished signatures here; the three-round signing ceremony
  coordinates separate share-holders through `xkmsctl frost`.
- **No scheduled rotation or version retention.** Rotation Policy records
  whether a key's rotation is due and at what interval; Auto rotate and
  Retain versions are disabled because the service runs no rotation
  scheduler and retires no versions by itself. Rotate by hand on Key
  Versions and disable or retire old versions there.
- **No per-operation MFA.** Key Access Policy disables Require MFA: the
  service has no per-operation MFA challenge and refuses the flag.
- **No barrier, audit, custodian or share screens.** Those surfaces are go-qrdb's and xkms does not re-expose them.
- **No cluster status, membership or auth-factor management.** Those are
  go-qrdb services; use `xkmsctl cluster` and `xkmsctl auth factor`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `https://host:8443/ui/` 404s | Headless binary built with the `noui` tag | Rebuild without `noui` (`make build-server`) |
| Daemon exits at startup with a `gaps: [...]` log line | Secure-by-default refused an insecure config | Fix the named control, or run `xkmsd init` |
| Login screen shows "Passkey sign-in is off" | `webauthn_enabled: false` in `/api/v1/capabilities` | Set `webauthn.enabled: true` (with an RP id and origins) in `xkmsd.yaml` |
| Enrol / Create account shows "Passkey sign-up is off" | Same flag: passkey sign-up needs the WebAuthn RP | Set `webauthn.enabled: true` in `xkmsd.yaml` |
| Login screen shows "Certificate sign-in is off" | `piv_login_enabled: false` | Set `auth.piv_login.enabled: true`, and have `tls.client_auth` request client certs |
| A screen shows "... is off on this server" | The subsystem is not wired (`capabilities` in `/api/v1/auth/me`) | Apply the setting the screen names and restart `xkmsd` |
| Desktop app: "remote mode requires XKMS_SERVER_URL or a saved bookmark" | Neither set | Set `XKMS_SERVER_URL`, or save a bookmark from inside the app once connected |
| Desktop standalone: nothing loads | `XKMS_CONFIG` config itself fails secure-by-default validation | Same fix as the server-hosted refusal above — the standalone engine is the same `pkg/server.Server` |

## Where to go next

- Every screen's REST/CLI equivalent: [api.md](api.md)
- What's actually wired under the hood, and the two open gaps: [engineering.md](engineering.md)
- Build and env-var reference: [cli.md](cli.md)
