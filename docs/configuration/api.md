# Configuration — Server Key Reference

> **Status: REFERENCE** · Repo: `go-xkms` · Last verified: 2026-12-23
> Source: `pkg/config` (`load.go`, `config.go`, `acme.go`, `acme_policy.go`, `acme_ct.go`) and the code that reads each key.

This page lists the keys of the `xkmsd` configuration file, their types and
the value used when a key is absent. The [user guide](../xkmsd-configuration/user.md) explains how
the file, the environment and the flags combine.

## Finding the configuration file

| Source | Effect |
|---|---|
| `--config PATH`, `-c PATH` | the file to load; default `/etc/xkms/xkmsd.yaml` |
| `XKMS_CONFIG` | the file to load; when it is set and not empty it replaces the flag's value |

`XKMS_CONFIG` is the one setting where the environment wins over a flag.

## Names

- A key's variable is `XKMS_` plus its path, uppercased, with dots and hyphens
  turned into underscores: `barrier.sealed_window_timeout` is
  `XKMS_BARRIER_SEALED_WINDOW_TIMEOUT`.
- A variable that is present but empty is a value, not an absence.
- The file is not expanded: `${NAME}` in a value is plain text.
- `barrier.passphrase` and `acme.reuse_tls` were removed. Setting either one,
  in the file or the environment, stops `xkmsd` with an error that names it.
- Any other unknown key is ignored without a message, so check spelling here.

## Security-relevant defaults

"Unset" is what the code does when the key is absent. `xkmsd` checks the whole
configuration before it opens anything, and refuses to start on the values
marked **refused**. There is no switch that skips the check.

| Setting | Unset | At start-up |
|---|---|---|
| `server.host` | empty: every interface, IPv4 and IPv6 | accepted; `configs/xkmsd.yaml` sets `127.0.0.1` |
| `protocols.*` | every protocol off, the Unix socket included | **refused** until at least one is on |
| `tls.enabled` | `false` | **refused** |
| `tls.client_auth` | `none` | **refused** when `auth.type` is `mtls`, or `composite` with `mtls` among its methods or no methods listed |
| `auth.enabled` | `false` | **refused** |
| `auth.type` | empty | **refused**, as are `none`, `noop`, `adaptive` and unknown values; use `jwt`, `mtls` or `composite` |
| `auth.enable_rbac` | `false`: the API server still checks the permission each route and RPC declares; the further checks the xkms service makes below the route allow the caller | accepted; `configs/xkmsd.yaml` leaves it unset |
| `barrier.enabled` | `false` | **refused** |
| `barrier.strategy` | `passphrase` | accepted; starts sealed and never unseals itself |
| `barrier.sealed_window_allow_remote` | `false` | a sealed node refuses a non-loopback `server.host` |
| `barrier.sealed_window_timeout` | 15 minutes | the process exits when it is still sealed after this time |
| `ca` | absent | **refused** |
| `cors.enabled` | `false` | accepted; an allowed origin of `*` is **refused** |
| `auth.audit` | absent: the last 1024 records in memory, lost at restart | accepted; see [Audit](#audit) |
| `metrics.enabled` | `false` | accepted; when on, the endpoint is plain HTTP on `server.host` |
| `crypto.allow_weak_hashes`, `crypto.allow_legacy_key_wrap` | `false` | accepted |

With ACME enabled, turning off `acme.audit`, `acme.rate_limit` or one of its
categories is also refused.

### Auto-unseal

| `barrier.strategy` | Unseals by itself at start-up |
|---|---|
| `passphrase` (default), `shamir` | no; an operator unseals after every start |
| `tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`, `vault` | yes, while the hardware or provider releases the key. `awskms`, `gcpkms` and `azurekv` also need `backends.<strategy>.credential_source`: `instance` or `preseal`; without it the node does not start |
| `none` | yes; nothing protects the root key |

See [Sealing and Barrier](../sealing-and-barrier/user.md).

### TLS

- The shared API listener (REST, HTTP/3, gRPC, MCP) accepts TLS 1.3 only.
  `tls.min_version`, `tls.max_version` and `tls.cipher_suites` do not change
  it. The ACME listener has its own `acme.tls.min_version` (default TLS 1.3)
  and `acme.tls.max_version`, which it does apply.
- `tls.client_auth`: `require` and `require_and_verify` both demand a
  certificate that verifies; `verify` checks one if the client sends it;
  `request` asks and does not check. On the ACME listener `require` demands
  a certificate without verifying it.
- `tls.server_cn` is required when a CA is configured and no
  `cert_file`/`key_file` is given.
- `tls.include_localhost_sans` is `true`.

### Audit

Audit records go to a file only when `auth.audit.enabled` is `true` **and**
`auth.audit.path` is set. The file is an HMAC chain. In every other case the
node keeps the most recent 1024 records in memory. The ACME trail is separate:
it is on by default and writes `<acme.data_dir>/audit.log`.

## Listeners and protocols

| Key | Type | Unset | Limits and notes |
|---|---|---|---|
| `server.rest_port` | int | none | 1–65535 when `protocols.rest`; also the port of the sealed window |
| `rest.http3` | bool | `true` | serve HTTP/3 on `server.rest_port`; `false` makes the port TCP only. Flag `--rest-http3` |
| `server.grpc_port` | int | none | 1–65535 when `protocols.grpc` |
| `server.mcp_port` | int | `9444` | 1–65535 when `protocols.mcp` |
| `server.quic_port` | int | none | must be 1–65535 when `protocols.quic`, but nothing listens on it: HTTP/3 uses `server.rest_port` and is set by `rest.http3` |
| `server.noise_port` | int | none | port of the Noise bootstrap listener |
| `server.trusted_proxies` | list | empty | IP addresses or CIDR prefixes |
| `unix.socket_path` | string | `/var/run/xkms/xkms.sock` | gRPC over TLS |
| `metrics.port`, `metrics.path` | int, string | none | set both when `metrics.enabled` |
| `logging.level` | string | none; required | `debug`, `info`, `warn`, `error`, `fatal` |
| `logging.format` | string | none; required | `json`, `text`, `console` |
| `cors.max_age_seconds` | int | 3600 | |
| `ui.enabled` | bool | `true` | |
| `ui.path_prefix` | string | `/ui/` | |

Any of `unix`, `rest`, `grpc`, `quic` or `mcp` needs
`datastore.mode: standalone` and `tls.enabled: true`.

## Datastore

| Key | Type | Unset | Limits and notes |
|---|---|---|---|
| `datastore.engine` | string | `pebble` | `memory`, `file`, `pebble` |
| `datastore.mode` | string | `standalone` | `standalone`, `remote` |
| `datastore.path` | string | none | required in `standalone` mode |
| `datastore.max_open_homes` | int | 0: go-qrdb's default | tenant homes kept open at once; not negative, and only in `standalone` mode |
| `datastore.remote.address` | string | none | required in `remote` mode |
| `datastore.remote.transport` | string | none | `rest` or `grpc` in `remote` mode |

## Authentication and sessions

| Key | Type | Unset | Limits and notes |
|---|---|---|---|
| `auth.jwt.public_key_file` | string | none | required for `auth.type: jwt`; `issuer` and `audience` are required with it |
| `auth.composite.methods` | list | the default chain, which accepts mTLS | |
| `auth.session.access_token_ttl` | duration string | 15 minutes | |
| `auth.session.refresh_token_ttl` | duration string | 8 hours | |
| `auth.session.login_rate_per_min` | int | 10 | per client address |
| `auth.piv_login.enabled` | bool | `false` | needs TLS, a `tls.client_auth` other than `none`, and exactly one of `attestation_roots` or `allow_unattested` |

### WebAuthn

| Key | Type | Unset | Notes |
|---|---|---|---|
| `webauthn.rp_display_name` | string | the value of `rp_id` | name shown to users |
| `webauthn.rp_origins` | list | `https://<rp_id>` | |
| `webauthn.user_verification` | string | `preferred` | |
| `webauthn.resident_key` | string | `preferred` | |
| `webauthn.attestation_preference` | string | `none` | `none`, `indirect`, `direct`, `enterprise` |
| `webauthn.jwt_key_id` | string | none | key that signs login tokens |
| `webauthn.jwt_issuer` | string | none | `iss` claim of those tokens |
| `webauthn.jwt_audience` | list | none | `aud` claim of those tokens |

## Backends

`default_backend` is required and at least one backend must be enabled. Keys of
the individual backends are in
[Crypto Backends](../crypto-backends/engineering.md#per-backend-configuration).
The paired-phone backend also has:

| Key | Type | Unset | Notes |
|---|---|---|---|
| `backends.phone.device_address` | string | none | Bluetooth address, or `host:port` |
| `backends.phone.phone_static_key` | string | none | the phone's Noise public key, hex |
| `backends.phone.request_timeout` | duration | 30 seconds | per request |

Secret fields, such as `backends.pkcs11.pin`, take a `credential://` reference.

## Certificate authority

These are keys of one entry under `ca.identity`. The rest are in
[Certificate Authority](../certificate-authority/engineering.md).

| Key | Type | Notes |
|---|---|---|
| `subject.organizational-unit`, `subject.postal-code` | string | subject attributes |
| `sans.ips`, `sans.uris` | list | IP address and URI names |
| `sans.hardware-module.hw-type`, `.hw-serial` | OID, string | hardware module name |
| `parent-ca` | string | common name of the issuing CA, for an intermediate |
| `crl-distribution-points` | list | URLs written into issued certificates |
| `ocsp-servers`, `issuing-certificate-urls` | list | URLs for the authority information access extension |
| `policy-identifiers` | list | certificate policy OIDs |
| `crl-validity-days` | int | 0 or unset means 7 |
| `max-path-length`, `max-path-length-zero` | int, bool | path length constraint; the second one states an explicit zero |
| `certificate-file` | string | PEM certificate of an offline root. Root entry only, with no `keys`; the root key never reaches the node |
| `keystores.tpm2.srk-handle`, `keystores.tpm2.srk-auth` | handle, URI | storage root key of the entry's TPM keystore |

`ca.tcg-config` holds the TPM manufacturer trust anchors used to check
endorsement key certificate chains.

## ACME

When `acme.enabled` is `true`, these keys are required: `https_addr`,
`external_url`, `keystore_backend` (an enabled backend), `caa_identities`,
`tls.cert_file`, `tls.key_file` and at least one challenge.

| Key (under `acme.`) | Type | Unset | Notes |
|---|---|---|---|
| `directory_path` | string | `/acme` | |
| `data_dir` | string | `<datastore.path>/acme` | |
| `terms_of_service` | string | none | URL in the directory `meta` object |
| `external_account_required` | bool | `false` | demand external account binding for every new account |
| `endorse_eab_required` | bool | `true` | demand it for `endorse-01` |
| `challenges.http01`, `.dns01`, `.enroll01`, `.endorse01`, `.device_attest01` | bool | `false` | `device_attest01` also needs TPM or DICE roots |
| `challenges.allow_private_targets` | bool | `false` | let validation connect to private addresses |
| `nonce.lifetime`, `nonce.max_used` | duration, int | 10 minutes, 65536 | |

### ACME audit

| Key (under `acme.audit.`) | Unset |
|---|---|
| `enabled` | `true` |
| `max_size_mb` / `max_age_days` / `max_backups` | 100 / 365 / 10 |
| `buffer_size` / `flush_interval_seconds` | 100 / 5 |
| `format` | `json`, the only format |

### ACME rate limits

Each category is on by default. Negative values are refused.

| Key (under `acme.`) | Requests | Interval |
|---|---|---|
| `rate_limit` (per client) | 20 | 1 second |
| `rate_limit.tenant` | 20 | 1 second |
| `rate_limit.new_account` | 10 | 1 hour |
| `rate_limit.new_order` | 300 | 3 hours |
| `rate_limit.certificate` | 50 | 3 hours |
| `rate_limit.failed_validation` | 5 | 1 hour |

### ACME issuance policy

| Key (under `acme.policy.`) | Type | Unset | Notes |
|---|---|---|---|
| `blocklist.use_defaults` | bool | `true` | block reserved names and reserved address ranges |
| `blocklist.high_risk_domains` | list | empty | the domain, its subdomains and its wildcard |
| `blocklist.admin_domains` | list | empty | same rule, for blocks that change more often |
| `blocklist.exact_fqdns` | list | empty | that name only, and the wildcard of its parent |
| `blocklist.cidrs` | list | empty | address ranges |
| `require_public_suffix` | bool | `true` | refuse names without a known public suffix |
| `reject_reserved_ips` | bool | `true` | refuse private, loopback and similar addresses |
| `allow_wildcards` | bool | `true` | |
| `identifier_challenge_types` | map | see below | keys `dns`, `ip`, `permanent-identifier` |

By default `dns` names are offered `http-01` and `dns-01`; `ip` and
`permanent-identifier` are offered `device-attest-01`, `enroll-01` and
`endorse-01`. A wildcard always uses `dns-01`.

### Certificate Transparency

Off until a log under `acme.ct.logs` is enabled.

| Key (under `acme.ct.`) | Type | Unset | Notes |
|---|---|---|---|
| `min_scts`, `min_operators` | int | 1 | |
| `submission_timeout` | duration | 10 seconds | |
| `max_parallel_submissions` | int | 10 | |
| `stagger_delay` | duration | 0 | wait between submissions |
| `logs[].tiled` | bool | `false` | the log uses the static-ct-api instead of RFC 6962 |
| `logs[].max_chain_length` | int | 0, no limit | longest chain the log accepts |

## Keys that have no effect

`xkmsd` accepts these keys but no code in the daemon acts on them. Do not rely
on them.

| Key | What happens instead |
|---|---|
| `ratelimit.*` (including `cleanup_interval_sec`, `max_idle_sec`) | there is no general request limit; login has `auth.session.login_rate_per_min` and ACME has `acme.rate_limit` |
| `health.enabled`, `health.path` | `/health` is always served with REST |
| `tls.min_version`, `tls.max_version`, `tls.cipher_suites` | not applied to the shared API listener, which is TLS 1.3 only |
| `tls.prefer_server_ciphers`, `tls.watch_cert_files` | replacing a certificate file needs a restart |
| `auth.jwt.secret`, `auth.jwt.algorithm` | tokens are verified with `public_key_file` |
| `webauthn.jwt_expires_in` | `auth.session.access_token_ttl` sets the lifetime |
| `pin.max_attempts`, `pin.lockout_duration` | not read |
| `backends.phone.config_path` | use the inline phone keys |
| `bootstrap.spki.*`, `bootstrap.dane.*` | not read by the server |
| `rng.*`, except `rng.mode` | `rng.mode` is read only when the backend PIN strategy is chosen; this includes `rng.pkcs11.slot_id` and `rng.pkcs11.pin_required` |
| `trust.*` | read by the client SDK, not by the server |

## Applying a change

`SIGHUP` applies the `logging` and `auth` sections. If the new file is not
valid, the running settings stay in force. Every other section needs a restart,
and a node with a `passphrase` or `shamir` barrier must be unsealed again after
it.
