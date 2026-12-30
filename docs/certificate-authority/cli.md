# Certificate Authority — CLI

> **Status: NORMATIVE** · Feature: `certificate-authority` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. Groups: `ca` (the authority), `cert` (certificate storage
against a key), `tls` (TLS material). Sources: `cmd/xkmsctl/ca.go`,
`cmd/xkmsctl/ca_tcg.go`, `cmd/xkmsctl/cert.go`, `cmd/xkmsctl/tls.go`.

Global flags — including `--backend`, `--transport`, `--server`, `--token` and
the TLS set — are documented in
[`../key-management/cli.md`](../key-management/cli.md) §Global flags.

ACME verbs are not here. See [`../acme-issuance/cli.md`](../acme-issuance/cli.md).

## `xkmsctl ca`

### `ca bundle`

Fetch the CA bundle. No flags. Works before authentication when the server's
public bootstrap route is used.

```
xkmsctl --server https://kms.example.com:8443 ca bundle > ca-bundle.pem
```

### `ca certificate`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--identity` | string | `""` | no — CA identity/CN; empty selects the default CA |

```
xkmsctl ca certificate --identity "Example Intermediate CA" -o json
```

### `ca sign-csr`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--csr` | string | — | **yes** — path to a CSR PEM file |
| `--profile` | string | `""` | no — certificate profile (`server`, `client`, `tls-peer`, …) |
| `--validity` | int | `0` | no — days; `0` uses the CA default; refused with `--spiffe-kind svc` |
| `--tenant` | string | `""` | with `--spiffe-kind` — the tenant named in the certificate's SPIFFE ID |
| `--spiffe-kind` | string | `""` | no — `user` or `svc`; `svc` is signed by the tenant's own CA |
| `--validity-seconds` | int | `0` | no — lifetime of a `svc` certificate; `0` is one hour, at most `86400` |
| `--output` | string | `""` | no — write the signed certificate as PEM |

```
xkmsctl ca sign-csr --csr node.csr --profile server --validity 90 --output node.crt
```

A service certificate, `spiffe://<tenant>/svc/<CommonName>`, is asked for with
`--spiffe-kind svc`. The tenant's own CA signs it under the `x509-svid` profile.
The caller needs `certs:issue_service`, and a tenant without a CA is refused:

```
xkmsctl ca sign-csr --csr payments.csr --tenant acme --spiffe-kind svc --validity-seconds 3600
```

Without `--spiffe-kind svc`, `--profile x509-svid` is refused, and
`--profile ipsec-vtep` always is: those profiles take their names only from the
issuing caller, and the CLI carries the CSR's names. See the user guide's SDK
flow.

### `ca issue`

Generate a key and a certificate in one step.

| Flag | Type | Default | Required |
|---|---|---|---|
| `--cn` | string | — | **yes** — common name |
| `--profile` | string | `""` | no |
| `--org` | string | `""` | no |
| `--sans` | string | `""` | no — comma-separated, e.g. `DNS:example.com,IP:198.51.100.7` |
| `--validity` | int | `0` | no — days; `0` uses the CA default |
| `--algorithm` | string | `""` | no — `ecdsa-p256`, `rsa2048`, `ed25519` |
| `--output` | string | `""` | no — write the certificate as PEM |

```
xkmsctl ca issue --cn gateway.example.com --profile server \
    --sans DNS:gateway.example.com,DNS:gw.example.com \
    --algorithm ecdsa-p256 --validity 90 --output gateway.crt
```

### `ca revoke`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--serial` | string | — | **yes** — hex serial |
| `--reason` | int | `0` | no — RFC 5280 reason code; `0` is unspecified |

```
xkmsctl ca revoke --serial 0a1b2c3d4e5f --reason 1
```

Requires `certs:revoke` and is further confined to the serial's issuing
tenant: every caller can revoke only a certificate issued for its own
tenant, and a foreign tenant's serial answers exactly like an unknown one.
A system-tenant caller — `xkmsctl` over the local unix socket included —
revokes only the system/platform scope's certificates (go-xkms#1406). See
[api.md](api.md#revoke-is-confined-to-the-certificates-issuing-tenant-go-xkms1229).

### `ca crl`

Forces regeneration of the CRL (`POST /ca/crl`) and writes the result, even
when a still-valid CRL is already published. There is no CLI verb for the
cheap read (`GET /ca/crl`, which only regenerates when necessary) yet; fetch
it directly — see [api.md](api.md).

| Flag | Type | Default |
|---|---|---|
| `--output` | string | `""` — write the CRL (PEM); stdout when omitted |

```
xkmsctl ca crl --output current.crl
```

### `ca status`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--serial` | string | — | **yes** — hex serial |

Reports whether the serial is revoked.

```
xkmsctl ca status --serial 0a1b2c3d4e5f
```

### `ca requests`

Lists the signing requests (PEM, one per CA identity) that wait for a
certificate from an offline root (`GET /api/v1/ca/offline/requests`,
`certs:read`). No flags.

```
xkmsctl ca requests -o json
```

### `ca import`

Imports one CA certificate the offline root signed for a waiting identity
(`POST /api/v1/ca/offline/import`, `certs:issue`), then names the identities
that still wait. The CA works once none wait.

| Flag | Type | Default | Required |
|---|---|---|---|
| `--cert` | string | — | **yes** — the CA certificate, PEM or DER |

```
xkmsctl ca import --cert intermediate.pem
```

### `ca tcg`

TPM certificate verbs (`cmd/xkmsctl/ca_tcg.go`). The TPM side and the
attestation semantics are in [`../tpm2/cli.md`](../tpm2/cli.md).

| Verb | Required flags | Other flags |
|---|---|---|
| `ca tcg sign-csr` | `--cn`, `--csr` (packed `TCG_CSR_IDEVID`) | `--org`, `--output` (directory, DER) |
| `ca tcg enroll` | `--cn`, `--packed-csr` (packed `TCG_CSR_IDEVID`) | `--org`, `--output` (directory) |
| `ca tcg enroll-complete` | `--enrollment-id`, `--activated-secret` (file the device's TPM2_ActivateCredential recovered) | `--output` (directory) |
| `ca tcg issue-lak` | `--tpm-manufacturer`, `--tpm-model`, `--tpm-firmware`, `--iak-cert`, `--certify-info`, `--signature`, `--signature-algorithm`, `--lak-public-area` | `--nonce`, `--output` (PEM) |

There is no `ca tcg issue-ek`: an EK certificate comes only from the ACME
challenge `endorse-01` (see [`../acme-issuance/cli.md`](../acme-issuance/cli.md)).
There is no `ca tcg issue-ak`: an AK certificate from a bare public key is
not issued. Use `ca tcg enroll`, then `ca tcg enroll-complete` (see
[api.md](api.md#tcg-enrollment-tcgcaservice)). Both commands print only the
sizes of what they receive (`ca tcg enroll` also prints the enrollment ID).
To keep the data, give `--output <dir>`: `ca tcg enroll --output <dir>` writes
`credential_blob.bin` and `encrypted_secret.bin`, and
`ca tcg enroll-complete --output <dir>` writes `iak_cert.der` and
`idevid_cert.der`.

## `xkmsctl cert`

Certificate storage bound to a keystore key. These are storage verbs, not
issuance verbs.

| Verb | Args | Purpose |
|---|---|---|
| `cert save <key-id> <cert-file>` | key id, PEM file | Store a certificate against a key |
| `cert get <key-id>` | key id | Retrieve it |
| `cert delete <key-id>` | key id | Remove it |
| `cert list` | — | List stored certificates |
| `cert exists <key-id>` | key id | Existence check |
| `cert save-chain <key-id> <cert-file>...` | key id, PEM files | Store a chain |
| `cert get-chain <key-id>` | key id | Retrieve the chain |
| `cert generate-ca` | flags | Generate a self-signed CA certificate and key locally |
| `cert issue` | flags | Issue a certificate locally, signed by a CA certificate and key file |

```
xkmsctl cert save web-tls web.crt
xkmsctl cert get-chain web-tls > web-chain.pem
xkmsctl cert exists web-tls && echo present
```

`cert generate-ca` flags: `--cn` (required), `--org` (default `Go xKMS`),
`--ou`, `--country`, `--province`, `--locality`, `--validity` (days, default
`3650`), `--key-algorithm` (`rsa`, `ecdsa`, `ed25519`; default `ecdsa`),
`--key-size` (default `256`), `--output`, `--key-output`.

`cert issue` flags: `--ca-cert`, `--ca-key`, `--cn` (required), `--type`
(`server`, `client`, `tls-peer`; default `server`), `--org`, `--ou`,
`--country`, `--province`, `--locality`, `--validity` (days, default `365`),
`--key-algorithm` (default `ecdsa`), `--key-size` (default `256`), `--dns`,
`--ip`, `--email` (each comma-separated), `--output`, `--key-output`.

Every `cert` verb, and `tls get`, works in the calling tenant's certificate
namespace: `cert list` shows only that tenant's certificates, and another
tenant's certificate reads as not found. A `<key-id>` cannot contain `/`.

## `xkmsctl tls`

| Verb | Args | Purpose |
|---|---|---|
| `tls get <key-id>` | key id | Fetch the certificate and chain for a key. The private key is never returned: it stays in the backend that holds it |

```
xkmsctl tls get web-tls -o json
```

## DANE

TLSA record generation and DANE verification are verbs of the trust-bootstrap
group (`bootstrap dane`, `bootstrap generate-tlsa`,
`cmd/xkmsctl/bootstrap_dane.go`), not of `ca`. They are documented in
[`../trust-bootstrap/cli.md`](../trust-bootstrap/cli.md), because their purpose
is establishing trust in a server you have not met, not operating the CA.

## Exit codes

`0` on success; non-zero on any error, with the typed error on stderr.
`-o json` puts structured output on stdout.

## Parity coverage

`CommandDefinition` entries exist in
`test/integration/api/commands/commands.go` for `ca-bundle`, `ca-certificate`,
`ca-crl`, `ca-issue`, `ca-revoke`, `ca-sign-csr`, `ca-sign-csr-tls-peer`,
`ca-status`, `cert-get`, `cert-list`, `tls-get`, `tls-cert-save` (`cert save`),
`tls-chain-save` (`cert save-chain`) and `tls-cert-delete` (`cert delete`) — the `ca` group is the best-covered group in the repo.

**Defect (parity suite is behind):** `cert exists`, `cert get-chain`, `cert generate-ca`, `cert issue`,
`ca requests`, `ca import` and the `ca tcg` verbs have no definitions.
