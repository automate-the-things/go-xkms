# ACME Issuance — CLI

> **Status: NORMATIVE** · Feature: `acme-issuance` · Repo: `go-xkms` · Last verified: 2026-12-27

Two binaries cover ACME, on opposite sides of the protocol:

- **`trusted-acme-client`** (`cmd/acme-client`) is the automated client
  side — an ACME client that requests, renews, and deploys certificates.
  Command groups: `account`, `cert`, `device`, `service`, plus `version` and,
  in a binary built with the `gui` tag, `serve`.
- **`xkmsctl acme`** (`cmd/xkmsctl`) is the CA operator's administration
  surface for the ACME server itself — accounts, issued certificates,
  external account bindings (EAB), and CA status/statistics — documented in
  [`xkmsctl acme` (admin)](#xkmsctl-acme-admin) below. It brings `xkmsctl` to
  parity with go-trusted-ca's retired `cactl` for account, certificate, EAB,
  and CA status/stats administration.

The CA operator's *certificate hierarchy* verbs (`ca sign-csr`, `ca issue`,
`ca revoke`, `ca crl`) are a separate, non-ACME surface documented at
[`../certificate-authority/cli.md`](../certificate-authority/cli.md).

## No `cactl` binary

go-xkms has no `cactl`; `trusted-acme-client` is the ACME client. The
integration suite `test/integration/acmeadmin` drives
`xkmsctl acme --acme-transport rest` against an `xkmsd` that its own
`docker-compose.yml` builds from this repository.

## Global flags

Registered on the root command (`cmd/acme-client/main.go:110-112`):

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--config`, `-c` | string | the first file found on the search path below | Config file path |
| `--log-level` | string | `info` | `debug`, `info`, `warn`, `error` |
| `--log-format` | string | `json` | `json`, `text` |

Without `--config` the client looks for `~/.trusted-acme-client.yaml`, then
`~/.config/trusted-acme-client/config.yaml`, then
`/etc/trusted-acme/client-config.yaml` (`pkg/acme/client/service/config.go`,
`configSearchPaths`). With none of them it runs on its defaults.

`--log-level` is the key `logging.level` and `--log-format` the key
`logging.format`. An environment variable `ACME_CLIENT_<KEY>` (`.` and `-`
become `_`, as in `ACME_CLIENT_LOGGING_LEVEL`) overrides the file for a key
that has a default or a flag, or that the file sets. A flag overrides both. An
unknown log level is refused.

Without a subcommand, a binary built with the `gui` tag opens the desktop GUI
when a display is available. Otherwise it prints the help (`runRoot`,
`cmd/acme-client/main.go:127`).

Each command is its own process and reads the config file at start. No command
writes the config file.

## `trusted-acme-client account`

| Verb | Args | Purpose |
|---|---|---|
| `account add <name>` | account name | Check account settings; saves nothing (see below) |
| `account list` | — | List configured accounts |
| `account show <name>` | account name | Account detail |
| `account remove <name>` | account name | Check that an account can be removed: it must exist and no certificate spec may name it. The config file is not changed |

### `account add <name>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--directory` | string | — | **yes** — ACME directory URL |
| `--email` | string | — | **yes** — contact email |
| `--key-algorithm` | string | `ECDSA` | no — `ECDSA`, `RSA`, `ED25519` |
| `--key-store` | string | `software` | no — `software` or `file` |
| `--key-curve` | string | `P-256` | no — `P-256`, `P-384`, `P-521` |

```
trusted-acme-client account add prod \
    --directory https://acme.example.com:8443/acme/directory \
    --email ops@example.com \
    --key-algorithm ECDSA --key-curve P-384
```

The account key is generated in process memory and is never written to
disk. The client has no TPM or PKCS#11 backend for account keys, so any
other `--key-store` (such as `tpm2` or `pkcs11`) is refused with
`ErrUnsupportedAccountKeyStore` before any key is generated or any request
is sent; the same check runs when a command builds the client for an
account loaded from the configuration file
(`pkg/acme/client/service/account_manager.go`, `checkAccountKeyStore`). A
software key never stands in for a hardware one: an account key is a
certificate-issuing capability.

`account add` checks these settings, but it does not save them: the account
exists only until the command ends. It makes no ACME `newAccount` request. To
use an account in the other commands, write it to the config file:

```yaml
accounts:
  prod:
    directory: https://acme.example.com:8443/acme/directory
    email: ops@example.com
    key:
      algorithm: ECDSA
      store: software
      ecc:
        curve: P-384
    trusted_roots:              # PEM text of the CA that signed the server's TLS certificate
      - |
        -----BEGIN CERTIFICATE-----
        ...
        -----END CERTIFICATE-----
    eab:                        # only when the server requires external account binding
      kid: <key ID>
      hmac_key: <MAC key, base64url>
```

The client does not use the system's trusted roots. Name the CA of an
`https://` directory in `trusted_roots`. The entries are PEM text, not file
paths. With `trusted_roots` set, the client refuses plain HTTP for every
request and redirect.

The account is registered with the directory server when a command that needs
an order for it runs — `cert request`, `cert renew`, or `device
enroll`/`device attest`. The account key lives only as long as the process, so
each such command registers a new account. One long-running process
(`service start`, `serve`) keeps its account.

## `trusted-acme-client cert`

Certificates are named specs in the config file — subject, SANs, key
parameters and challenge type are configured once, and the verbs act on the
name.

| Verb | Args | Flags | Purpose |
|---|---|---|---|
| `cert request <name>` | spec name | — | Request a new certificate for the spec |
| `cert list` | — | `--account <name>` (filter) | List certificates |
| `cert show <name>` | spec name | — | Certificate detail, also of one an earlier command issued |
| `cert renew <name>` | spec name | — | Renew: a new request for the spec, with a new key |
| `cert revoke <name>` | spec name | `--reason <int>` (default `0`) | Revoke — `0` unspecified, `1` keyCompromise, `3` affiliationChanged, `4` superseded, `5` cessationOfOperation |
| `cert deploy <name>` | spec name | — | Write the certificate and key to the paths in the spec's `deploy` block. Fails while the key is not kept, see below |

```
trusted-acme-client cert request web-prod
trusted-acme-client cert list --account prod
trusted-acme-client cert renew web-prod
```

A certificate spec, and the settings the client answers `http-01` with:

```yaml
certificates:
  web-prod:
    account: prod
    subject:
      cn: www.example.com
    sans:
      dns: [www.example.com]
    key:
      algorithm: ECDSA
      store: software
      ecc:
        curve: P-256
    challenge: http-01          # the default
    deploy:
      cert_path: /etc/web/tls.crt
      key_path: /etc/web/tls.key
      post_hook: systemctl reload web
    renewal:
      auto: true
      days_before: 30
challenge:
  http01:
    port: "80"                  # the client's own responder; host is optional
    # webRoot: /var/www/html    # or: write the token under a running web server
```

With `webRoot` set, the client writes the token file there and starts no
responder. The client sets up only `http-01` for a certificate request.

`deploy` needs both paths. The certificate file has mode 0644 and holds the
leaf followed by the intermediates; the key file has mode 0600. `post_hook`
runs through `sh -c` after both files are written.

**What is kept between commands.** `cert request` and `cert renew` write one
record for each spec to the store the `storage` block names: the certificate,
its chain, the account, and when it was issued and deployed. `cert show`, the
REST API and the renewal service read that record, so they see what another
command issued. A renewal replaces it. The record outlives its spec: `cert
show` still shows the certificate of a spec that was removed from the
configuration.

**The private key is not kept.** It ends with the command that requested the
certificate. Give the spec a `deploy` section, and `cert request` and `cert
renew` write the certificate and its key to the configured paths before they
end. Without one, both commands say that the key was not kept. A later `cert
deploy` fails with `ErrDeployFailed` and writes nothing.

| Case | Result |
|---|---|
| The spec has no issued certificate | `cert show` prints the spec as `not yet issued`. `cert revoke` and `cert deploy` fail with `ErrNoIssuedCertificate` |
| The state cannot be read | `cert show` fails. The renewal service reports the error and orders nothing. `GET /api/v1/certificates/{name}` answers 500 |
| `key.store` is not `software` or `file` | `cert request` and `cert renew` fail before an order is made. An empty value is refused too |
| The state cannot be read before the order | `cert request` and `cert renew` fail before an order is made |
| The certificate was issued but could not be recorded | The command fails, and the error gives the certificate's serial number in hexadecimal |
| The certificate was recorded but its deployment did not finish | The command fails. For a spec with `renewal.auto: true` and a `deploy` section, the renewal service deploys the certificate again while it holds the key. When the key is gone but both files were written, it runs the post hook again and orders nothing. When the files could not be inspected, when one of the paths is a symbolic link or not a regular file, or when group or others can write the certificate file, it reports the error and orders nothing. Otherwise it orders a replacement, on Windows in every case |
| Another process is ordering, deploying or revoking the certificate of the spec | `cert request`, `cert renew`, `cert deploy` and `cert revoke` fail before a request is sent or a file is written. The renewal service leaves the spec alone until its next check. A process that died blocks others for at most a minute |
| The certificate was revoked but its record could not be deleted | `cert revoke` fails, and the error gives the serial number of the revoked certificate. The renewal service does not deploy it and orders a replacement. Another `cert revoke` deletes the record without a request to the server. `cert revoke` always acts on the current certificate: when a replacement was issued since, it revokes that. `cert show` prints the expiry date of the current certificate, but not its serial number. When the error also says that the record could not be marked, another `cert revoke` asks the server again |
| The server gave no answer to `cert revoke`, or an error other than `unauthorized` or `badRevocationReason` | The revocation is pending. `cert deploy` fails and sends the server nothing. Another `cert revoke` asks the server again with the reason of the first one, whatever `--reason` says. `cert request`, `cert renew` and the renewal service ask it again before they order a replacement, and fail while it does not decide |

`cert revoke`, run as a command of its own, finds the record but fails. The
account key is not kept either, so the command signs with a new one, and
`xkmsd` refuses a key that holds no authorization for the certificate's names
(`pkg/acme/server/handlers/revoke_cert.go`, `authorizeRevocation`). The record
stays. To revoke, the CA operator uses
[`xkmsctl acme cert revoke`](#xkmsctl-acme-cert).

## `trusted-acme-client device`

The hardware-identity path. This is what `enroll-01` and `device-attest-01`
exist for. Like certificates, devices are named specs in the config file
(`devices.<name>`) — the account, the TPM to open, the ACME permanent
identifier, the common name and, for `enroll-01`, the local challenge
server's bind address/port are configured once, and the verbs act on the
name. `device attest` opens no challenge server: the attestation is POSTed to
the ACME server (draft-ietf-acme-device-attest). There is no flag-based, config-free form.

| Verb | Args | Purpose |
|---|---|---|
| `device enroll <name> [--config-out <path>]` | spec name | Enroll the device via `enroll-01`, issuing its IAK and IDevID certificates. With `mac:` on the spec, the server is first asked for the configuration the device's tenant pre-defined for it (matched by its EK and MAC): a device with none is issued nothing and goes to endorse-01: the command prints its endorsement request (`Endorsement request: ...`, its EK, MAC and a nonce) for an admin to approve, then fails; `--config-out` writes the downloaded configuration to a file at mode 0600 and needs `mac:` on the spec |
| `device attest <name>` | spec name | Attest the device via `device-attest-01`: the IAK certifies the certificate key, which the TPM holds under the Platform SRK |

```
trusted-acme-client device enroll edge-gateway-01
trusted-acme-client device attest edge-gateway-01
```

A minimal device spec:

```yaml
devices:
  edge-gateway-01:
    account: prod
    common-name: edge-gateway-01.example.com
    identifier: edge-gateway-01.example.com   # ACME permanent-identifier value
    mac: "02:00:5e:10:00:01"                  # optional: download its device configuration
    challenge:
      port: "8080"
    tpm:
      key-dir: /var/lib/trusted-acme/tpm-keys
      config:
        device: /dev/tpmrm0
```

`tpm` is optional. Left unset, the device opens go-xkms's own TPM2 defaults —
the in-process simulator, provisioned on first use — which is appropriate
only for development and testing; a production device spec must set
`tpm.config.device` (or `tpm.config.simulator: true` for an explicitly
simulated node) naming an already-provisioned TPM. go-xkms never
auto-provisions real hardware: an unprovisioned physical TPM is refused, not
silently provisioned, by this command.

`device attest` issues the certificate for a P-256 key the TPM holds under
the Platform SRK, named by `common-name`. The key is created on the first
attestation and reused on later ones. The evidence is a TPM2_Certify of that
key by the IAK, so the device needs its IAK certificate: run `device enroll`
first. On a hardware TPM that certificate is kept in `tpm.key-dir`, so set
`key-dir` when the two commands run as separate processes.
The evidence certifies a key, not PCR state, so a `pcr-selection` in the spec
does not reach the attestation.

## `trusted-acme-client service`

| Verb | Purpose |
|---|---|
| `service start` | Run the renewal service in the foreground until it is interrupted. It checks every 24 hours, first 24 hours after the start, and renews specs with `renewal.auto: true` that expire within `renewal.days_before` days. A spec with `renewal.auto: true` and no issued record is requested at the first check; a certificate that another process issued has a record and is not requested again. A certificate that was issued but never deployed is finished at a check, see [above](#trusted-acme-client-cert) |
| `service status` | Count the configured certificate specs and those with automatic renewal; it does not ask a running service |

## `trusted-acme-client serve`

Runs the client's web UI and REST API as a web service. The verb exists only in
a binary built with the `gui` tag (`cmd/acme-client/serve.go:14`). It serves no
challenge callbacks. `--tls-cert` and `--tls-key` are required unless
`--no-tls` is set.

| Flag | Type | Default |
|---|---|---|
| `--addr` | string | `:8443` |
| `--api-base-url` | string | `""` — derived from `--addr` when empty |
| `--tls-cert` | string | `""` |
| `--tls-key` | string | `""` |
| `--no-tls` | bool | `false` — **development and testing only** |

Every flag is also `serve.<key>` in the config file and `ACME_CLIENT_SERVE_<KEY>`
in the environment (`serve.api_base_url` / `ACME_CLIENT_SERVE_API_BASE_URL`),
flag over environment over file.

```
trusted-acme-client serve --addr :8443 --tls-cert client.crt --tls-key client.key
```

`--api-base-url` is the origin the browser UI is told to reach the REST API
at, advertised verbatim: an absolute `http` or `https` URL, optionally with a
mount prefix, and never ending in `/api/v1`, because the UI appends `/api/v1`
and the endpoint path itself (a value ending in it is refused). When it is
empty the origin is derived from the listen address: a wildcard bind (`:8443`,
`0.0.0.0:8443`, `[::]:8443`) advertises `https://localhost:8443`, and a named
or literal bind advertises that host. Bind every interface but publish the
name clients use:

```
trusted-acme-client serve --addr 0.0.0.0:9443 --api-base-url https://acme.example.com:9443 \
    --tls-cert client.crt --tls-key client.key
```

The value is rendered into the served page as a JavaScript string literal, so
a quote or a closing tag in it cannot break out of the injected script.

Never run `--no-tls` anywhere real. It is in the flag set for local test loops.

## `trusted-acme-client version`

Prints version, commit, build date and Go version. It does not read the config
file.

## `xkmsctl acme` (admin)

`xkmsctl acme` administers the ACME certificate authority go-xkms hosts.
xkmsd serves the ACME admin plane as REST under `/admin` and
`/api/v1/tenants` on its unified mTLS listener (`adminRoutes`,
`cmd/xkmsd/admin.go:67`, and `newAdminModule`, `:99-120`), not on the RFC 8555 listener (`acme.https_addr`). Every verb goes through the
ACME admin SDK (`sdk/go/acme`, `sdk/go/acme/client/admin`), never through
`pkg/acme/admin` directly, and the admin API is permission-gated
(`pkg/acme/admin`'s `PermissionGate`): a caller lacking the required role
gets a typed permission-denied error rather than a generic failure. A
tenant-scoped caller is additionally confined to its own tenant: naming
another tenant, or another tenant's role, user, account or certificate,
fails exactly as a missing one does (not found), and creating a tenant and
reading the audit trail are platform-only (go-xkms#1225; see
[`api.md`](api.md#admin-api-tenant-binding-responses)).

### Connecting

The ACME admin plane is not reachable through `xkmsctl`'s usual
`--server`/`--transport` flags — those address xkmsd's key and control
plane. `acme` subcommands take their own connection flags instead:

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--acme-server` | string | — | **required** — address of the ACME admin API (`https://host:8443`, `grpc://host:9443`, `grpcs://host:9443`, `quic://host:8443`, `mcp://host:9444`, `mcps://host:9444`, or a bare `host:port` routed by `--acme-transport`) |
| `--acme-transport` | string | empty, meaning `grpc` | transport to use when `--acme-server` carries no scheme: `rest`, `grpc`, `quic`, `mcp` (there is no `unix` adapter for the ACME admin plane) |

`xkmsctl`'s usual `--tls-cert`/`--tls-key`/`--tls-ca` flags supply client
TLS material for `https://`/`grpcs://`/`mcps://`/`quic://` targets or a bare
address whose transport requires TLS. A `grpc://` target uses TLS too when any
of these flags is set.

Every transport connects to xkmsd's admin plane. `rest` (`https://`) and
`quic` (`quic://`) call the admin REST routes (`pkg/acme/admin/routes.go`)
over HTTP/1.1-2 and over HTTP/3 on the REST port; `grpc`/`grpcs` call
xkmsd's `AdminService`, decoded by xkmsd's `json` codec
(`pkg/acme/api/server/codec.go`); `mcp`/`mcps` call the same RPCs as MCP
tools on one MCP session. The tests are
`TestAdminRequest_ServesAdminClientOverGRPC`
(`sdk/go/acme/transport/grpc/admin_test.go`),
`TestAdminRoutes_ServedByXKMSD`
(`sdk/go/acme/transport/quic/admin_served_test.go`) and
`TestAdminRequest_ServesAdminClientOverMCPSession`
(`sdk/go/acme/transport/mcp/admin_test.go`). The `acmeadmin` integration
suite (`test/integration/acmeadmin`) drives the CLI against a real xkmsd over
all four transports: `rest`, `grpc`, `quic` and `mcp`.

```
xkmsctl acme --acme-server https://ca.example.com:8443 account list
xkmsctl acme --acme-server grpc://ca.example.com:9443 --tls-ca ca.pem cert get 01:02:03:04
```

### `xkmsctl acme account`

| Verb | Args | Flags | Purpose |
|---|---|---|---|
| `account list` | — | `--page`, `--per-page`, `--status` | List ACME accounts |
| `account get <id>` | account ID | — | Get an account by ID |
| `account disable <id>` | account ID | — | Disable an account (existing certificates remain valid until expiry) |

```
xkmsctl acme --acme-server https://ca.example.com:8443 account list --status valid
xkmsctl acme --acme-server https://ca.example.com:8443 account get 12345
xkmsctl acme --acme-server https://ca.example.com:8443 account disable 12345
```

### `xkmsctl acme cert`

| Verb | Args | Flags | Purpose |
|---|---|---|---|
| `cert list` | — | `--page`, `--per-page`, `--status` | List issued certificates |
| `cert get <serial>` | serial number | — | Get a certificate by serial number |
| `cert revoke <serial>` | serial number | `--reason` (default `unspecified`) | Revoke a certificate (RFC 5280 reasons: `unspecified`, `keyCompromise`, `caCompromise`, `affiliationChanged`, `superseded`, `cessationOfOperation`, `certificateHold`, `removeFromCRL`, `privilegeWithdrawn`, `aaCompromise`) |

```
xkmsctl acme --acme-server https://ca.example.com:8443 cert list --status valid
xkmsctl acme --acme-server https://ca.example.com:8443 cert get 01:02:03:04:05:06:07:08
xkmsctl acme --acme-server https://ca.example.com:8443 cert revoke 01:02:03:04:05:06:07:08 --reason keyCompromise
```

### `xkmsctl acme eab`

External Account Binding (RFC 8555 §7.3.4) lets an ACME client
pre-authorize account creation with a MAC key issued out of band. go-xkms's
ACME server is multi-tenant and EAB is scoped to a tenant, so every verb
requires `--tenant`. This has no `cactl` equivalent — go-trusted-ca is
single-tenant and never had EAB admin verbs.

| Verb | Args | Flags | Purpose |
|---|---|---|---|
| `eab create` | — | `--tenant` (required), `--purpose`, `--external-account-id`, `--contact` (repeatable), `--expires-in-days` | Create an EAB; the MAC key is printed once, at creation, and is not retrievable again |
| `eab get <kid>` | key ID | `--tenant` (required) | Get an EAB by key ID (never returns the MAC key) |
| `eab delete <kid>` | key ID | `--tenant` (required) | Delete an EAB |
| `eab list` | — | `--tenant` (required), `--page`, `--per-page`, `--status`, `--purpose` | List EABs for a tenant |

```
xkmsctl acme --acme-server https://ca.example.com:8443 eab create \
    --tenant acme --purpose device-enrollment --contact mailto:ops@example.com
xkmsctl acme --acme-server https://ca.example.com:8443 eab list --tenant acme
xkmsctl acme --acme-server https://ca.example.com:8443 eab get --tenant acme <kid>
xkmsctl acme --acme-server https://ca.example.com:8443 eab delete --tenant acme <kid>
```

### `xkmsctl acme status` / `xkmsctl acme stats`

| Verb | Purpose |
|---|---|
| `status` | CA identity, version, initialization state, algorithms, root/intermediate CA |
| `stats` | Certificate/account/order counts |

```
xkmsctl acme --acme-server https://ca.example.com:8443 status
xkmsctl acme --acme-server https://ca.example.com:8443 stats
```

### `xkmsctl acme gui`

Opens the Wails desktop admin GUI (`pkg/acme/gui/admin`). The verb exists only
in a binary built with the `gui` tag (`cmd/xkmsctl/acme_gui.go:14`); the
default `xkmsctl` has no `acme gui`. Build it with `make build-cli-gui`
(`Makefile:639`), which adds `gui production webkit2_41` to the CLI tags and
needs cgo and webkit2gtk-4.1.

It takes the same connection flags as every other `acme` verb and connects
through the same SDK client (`connectACMEAdmin`, `cmd/xkmsctl/acme.go:250`), with
one difference: `--tls-cert` and `--tls-key` are required, because the admin
API identifies the operator by client certificate
(`cmd/xkmsctl/acme_gui.go:158`).

```
xkmsctl --tls-cert admin.crt --tls-key admin.key --tls-ca ca.crt \
    acme --acme-server grpcs://ca.example.com:9443 gui
```

`acmeGUIConfig` (`cmd/xkmsctl/acme_gui.go:153`) resolves the flags into the
admin app's `AdminGUIConfig`: the transport (`rest` for `http(s)://`, `grpc` for
`grpc(s)://` or a bare address, `quic`, `mcp`; `acme_gui.go:174`), the address
and the TLS files, keeping the window defaults. The window serves the embedded
admin SPA (`pkg/acme/web/packages/admin/dist`, `acme_gui.go:105`) and the
admin REST router in-process; no listening socket is opened. `acmeGUI` blocks
until the window closes (`acme_gui.go:116`).

| Refusal | Typed error |
|---|---|
| no `--acme-server` | `ACMEAdminAddressRequiredError` |
| `unix://` or an unknown transport | `ACMEAdminUnsupportedTransportError` |
| `--tls-cert` or `--tls-key` missing | `ACMEGUIIdentityRequiredError` (`acme_gui.go:76`) |
| embedded frontend unreadable | `ACMEGUIAssetsError` |

Every refusal is returned before a client is built or a window opened.

### Errors

A permission-denied response from the admin API's `PermissionGate`
surfaces as a distinct typed error (`ACMEAdminForbiddenError`) rather than
the generic per-verb failure sentinel, and a missing resource surfaces as
`ACMEAdminNotFoundError` — both readable at a glance and distinguishable
with `errors.As` by anything scripting against the CLI's exit path.

## Exit codes

`0` on success. On any error the binary writes `error: <message>` to stderr and
exits non-zero (`cmd/acme-client/main.go`). `xkmsctl` follows the same
convention (`error: <message>` to stderr, exit `1`).

## Parity coverage

**Defect: the entire `trusted-acme-client` surface has no `CommandDefinition`
in `test/integration/api/commands/commands.go`.** The ACME suites under
`test/integration/{acme-client,acmeclient,acme-multiprotocol,rfc8555}` exercise
the protocol and the client library, but the CLI verbs themselves are not in the
table-driven multiprotocol parity runner. Every `trusted-acme-client` verb is
therefore one side of a pair whose other side is missing. The `xkmsctl acme`
verbs do have entries there (`ACMECommands`).
