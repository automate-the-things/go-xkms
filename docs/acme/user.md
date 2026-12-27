# ACME GUIs — User Guide

> **Status: NORMATIVE** · Feature: `acme` · Repo: `go-xkms` · Last verified: 2026-12-27

go-xkms ships two browser apps for ACME work, built from one Svelte 5
workspace (`pkg/acme/web`):

- the **admin app**, for operators of the CA: certificates, accounts, orders,
  tenants, CAs, seal state and audit log;
- the **client app**, for the machine that requests certificates: ACME
  accounts, certificate request/renew/revoke/deploy, and TPM device
  enrollment and attestation.

Each app runs in more than one host. Pick the host first.

| You want to | Host | How to open it |
|-------------|------|----------------|
| Administer a running `xkmsd` from a browser | `xkmsd` | `https://<server>/admin-ui/` |
| Administer the CA from a desktop window | `xkmsctl acme gui` | see [cli.md](cli.md#admin-desktop-xkmsctl-acme-gui) |
| Manage a client from a desktop window | `trusted-acme-client` (no subcommand) | see [cli.md](cli.md#client-desktop-trusted-acme-client) |
| Manage a client from a browser | `trusted-acme-client serve` | `https://<host>:8443/ui/client/` |

## Prerequisites

- **Browser host (`/admin-ui`)**: a running `xkmsd` and a client certificate
  bound to a user, presented by your browser. See
  [Browsing the API interactively](../acme-issuance/user.md#browsing-the-api-interactively).
- **Admin desktop**: an `xkmsctl` built with `make build-cli-gui`, an admin
  client certificate and key, and the address of the ACME server.
- **Client desktop**: a `trusted-acme-client` built with the desktop tags (see
  [engineering.md](engineering.md#go-binaries)), a display (on Linux `DISPLAY` or `WAYLAND_DISPLAY` set), and a client config
  file (see [Client configuration](#client-configuration)).
- **Client web host**: a `trusted-acme-client` built with `-tags gui`, and a
  TLS certificate and key for `serve` (or `--no-tls` on a trusted network).

The desktop hosts open no network listener: the window talks to its API in
the same process. The two web hosts serve over the host's own TLS listener.

## Admin app

### First screen

When the app starts it reads the server's setup and barrier status:

| Server state | What the app shows |
|--------------|--------------------|
| Setup pending, embedded mode | Setup wizard |
| Sealed, embedded mode | Seal screen with unseal inputs |
| Anything else, or the status call fails | The main app |

No host serves the status routes (`/admin/setup/status` and
`/admin/barrier/status`), so today both hosts always show the main app.

### Views

The sidebar (titled "Trusted CA") has these entries:

| View | What it does |
|------|--------------|
| Dashboard | CA status and statistics, and the certificates that expire within 30 days (first five) |
| Seal Manager | Made for the barrier's seal state; no host serves its routes, so it shows no state and its actions fail |
| Certificates | Paginated certificate list, filter by status |
| Accounts | Paginated ACME account list, filter by status |
| CA Manager | Root CA status, each tenant's CA status, create tenant intermediate CAs |
| Orders | Order list, filter by status and account ID; open one for order detail |
| Tenants | Tenant list, filtered by status (`active`, `suspended`, `disabled`) when you select one; create a tenant; open tenant detail |
| Audit Log | Made for a paginated audit list with filters; neither host serves its data today, so it shows an error |
| Connection | Read-only: the API base URL. The "Connected" text is fixed and the Test Connection button does nothing |
| Settings | Theme: Light, Dark or System |

Tenant detail has four tabs: **Overview** (tenant information),
**Certificate Authorities** (CA status, create the tenant root CA and
intermediate CAs), **EAB Credentials** and **Settings**. The last two show
placeholder text only.

The admin app has no view for revoking a certificate, deactivating an
account, changing a tenant's status, or managing EAB credentials, roles and
users. Those operations exist in the API (see [api.md](api.md#admin-api)) and
in [`xkmsctl acme admin`](../acme-issuance/cli.md#xkmsctl-acme-admin).

### Common tasks

**Create a tenant**: on **Tenants**, choose **Create Tenant**. The Create
Tenant form has four fields, all required:

- **Tenant ID**: the tenant's unique identifier, for example `acme-corp`
- **Display Name**: the name shown in the list
- **First admin's username**: the user who administers the new tenant
- **First admin's key fingerprint**: the SHA-256 of that user's key, taken
  over its DER SubjectPublicKeyInfo, as 64 hex characters

A field left empty is named in the dialog and nothing is sent. When the server
refuses the create, the dialog stays open and shows the server's reason, which
names the field.

**Create an intermediate CA**: CA Manager (or the tenant's Certificate
Authorities tab) → Create Intermediate CA → fill in the form → submit.

The app cannot unseal the server, because no host serves the routes the Seal
Manager calls.

## Client app

### Views

The sidebar (titled "ACME Client") has these entries:

| View | What it does |
|------|--------------|
| Dashboard | Counts of configured accounts, configured certificates and certificates with auto-renewal |
| Accounts | List configured ACME accounts; remove one |
| Certificates | List certificates; request, renew, revoke (reason 0) or deploy one |
| Register | Add an ACME account: name, email, directory URL, key algorithm (software key store), optional EAB |
| Request Cert | Pick a configured certificate spec and request it |
| Renew Cert | Renew a configured certificate |
| Revoke Cert | Revoke a configured certificate with a chosen reason |
| Device Enroll | Enroll a TPM device (IAK and IDevID) |
| Device Attest | Get an attested certificate for an enrolled device |
| Challenges | Reference for the challenge types |
| Settings | Theme; shows the API base URL |

### Common tasks

**Add an account**: Register → fill in the fields → tick the terms box →
Submit. The account lasts until the process ends. To keep it, add it under
`accounts:` in the config file.

**Get a certificate**: define the certificate under `certificates:` in the
config file, then Request Cert → pick it → Request. The response shows the
subject and validity.

**Deploy a certificate**: Certificates → Deploy on the row. The client writes
it as the `deploy` block of its spec says.

### Client configuration

The client app has no configuration view. Everything comes from the client's
YAML file, read from (first found) `~/.trusted-acme-client.yaml`,
`~/.config/trusted-acme-client/config.yaml` or
`/etc/trusted-acme/client-config.yaml`, or from `--config`. Environment
variables use the `ACME_CLIENT_` prefix. The GUI never writes the file: an
account you add or remove there changes only the running process.

| Top-level key | Purpose |
|---------------|---------|
| `tenant_id` | Tenant the client acts for |
| `storage` | Where accounts and certificates are stored |
| `xkms` | Key backend |
| `logging` | Logging |
| `challenge` | Solver settings: `http01`, `dns01` |
| `accounts` | Named ACME accounts |
| `certificates` | Named certificate specs |
| `devices` | Named TPM devices for enroll and attest |

An **account** has `directory`, `email`, `key` (`algorithm`, `store`,
`hash`, `ecc.curve`, `rsa.key_size`, `password`), `transport`,
`server_addr`, `eab` (`kid`, `hmac_key`), `trusted_roots` and
`request_server_bundle`.

A **certificate** has:

| Key | Purpose |
|-----|---------|
| `account` | Account to issue under |
| `subject` | `cn`, `organization`, `country`, `province`, `locality` |
| `sans` | `dns`, `ip`, `email`, `uri` |
| `key` | Key parameters, as for accounts |
| `challenge` | Challenge type |
| `valid` | Requested validity in days |
| `deploy` | `cert_path`, `key_path`, `post_hook` |
| `renewal` | `auto` (bool), `days_before` (int) |
| `cross_signer` | Optional cross-signing: `account`, `directory`, `challenge` |

Renewal is per certificate; there is no global renewal setting.

A **device** has `account`, `common-name`, `identifier`, `mac`, `tpm`
(`key-dir`, `ek-certificate-pem`, `config`), `pcr-selection` and `challenge`
(`listen-host`, `port`, `timeout`).

### Challenge types

The challenge types the client defines are `http-01`, `dns-01`, `tls-alpn-01`,
`device-attest-01`, `enroll-01` and `endorse-01`. The default
`SupportedChallenges` list (`pkg/acme/client/trustedca_config.go`) is `http-01`, `dns-01`, `device-attest-01`, `enroll-01` and
`endorse-01` (no `tls-alpn-01`). The client's solvers answer `http-01` under
`/.well-known/acme-challenge/` and `dns-01` with a record at
`_acme-challenge.<name>`. The Challenges view describes each type; for the
issuance flow behind them see [acme-issuance/user.md](../acme-issuance/user.md).

## Theme

Both apps keep the chosen theme in browser local storage (key
`trustedca-theme`). Notifications close after 5 seconds; errors after 8.

## Troubleshooting

| What you see | What it means | What to do |
|--------------|---------------|------------|
| `no subcommand specified and no display available` | `trusted-acme-client` found no display, or was built without the `gui` tag | Set `DISPLAY` or `WAYLAND_DISPLAY`, or rebuild with the desktop tags (see [engineering.md](engineering.md#building)), or use a subcommand |
| Blank desktop window | The embedded client bundle is missing or stale | Rebuild the SPAs (`npm run build:client`), then the binary |
| 404 at `/admin-ui` on `xkmsd` | Wrong path or a stale build | The path is `/admin-ui/`; rebuild with `npm run build:admin` and `make build-servers` |
| 403 `gui/guard: forbidden origin` from `trusted-acme-client serve` | The request's `Origin` host differs from `Host` | Open the app from the same host name and port the server answers on |
| Audit Log fails | The desktop admin router does not serve `/admin/audit` (404). `xkmsd` has the route but configures no audit source for it (501) | Neither host shows this list today |
| "Set default intermediate" fails in the desktop admin app | The desktop admin router does not serve `.../default-intermediate-ca` | Use the `/admin-ui` host on `xkmsd` |
| Device Enroll or Device Attest fails with `missing required field: name` | The views send TPM fields, the API expects a device `name` | Use `trusted-acme-client device enroll <name>` / `device attest <name>`, or call the API with `{"name": ...}` (see [api.md](api.md#client-api)) |
| Theme toggle has no visible effect | Dark styles follow the OS setting | Change the OS colour scheme; see [engineering.md](engineering.md#theming) |

## Where to go next

- [cli.md](cli.md) — commands that start each host
- [api.md](api.md) — the HTTP API behind each app
- [architecture.md](architecture.md) — how the hosts serve one bundle
- [engineering.md](engineering.md) — building, frontend development, testing
