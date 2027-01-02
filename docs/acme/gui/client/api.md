# Client Embedded API

> **Status: REFERENCE** · Last verified: 2026-12-27
> Legacy, unabsorbed reference for the client router in `pkg/acme/gui/client/api/router.go`.

`clientapi.NewRouter(wf workflow.Workflow, service *svc.Service, logger, opts...)`
(`pkg/acme/gui/client/api/router.go:43`) serves these routes under `/api/v1`,
behind the `pkg/acme/gui/guard` middleware. The desktop app mounts the router
in the Wails asset server: it runs in-process and same-origin, and no port is
bound. `trusted-acme-client serve` serves the same router over TCP/TLS, with a
nil workflow (`cmd/acme-client/serve.go:99`). The desktop app passes a nil workflow too.

## Endpoints (`router.go:52-72`)

### Accounts

| Method | Path | Description |
|--------|------|-------------|
| GET | `/accounts` | List configured accounts |
| POST | `/accounts` | Add an account |
| GET | `/accounts/{name}` | Get an account |
| DELETE | `/accounts/{name}` | Remove an account |
| POST | `/account/register` | Register through the workflow; 400 in both shipped hosts, which have none |

**Add account request** (`addAccountRequest`, `acme_handlers.go:85`):
```json
{
  "name": "prod",
  "email": "admin@example.com",
  "directory": "https://kms.example.com/acme/directory",
  "key": { "algorithm": "ECDSA", "store": "software", "ecc": { "curve": "P-256" } },
  "transport": "",
  "server_addr": "",
  "trusted_roots": ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"],
  "request_server_bundle": false
}
```
`name`, `email` and `directory` are required (400 without them). A created account answers 201. A name that is already configured
answers 409. The account is added to the running process only: it is not
written to the config file.

`key` is needed, with `algorithm` and `store`. Send
`eab` only when the CA requires external account binding: `{ "kid": "...",
"hmac_key": "<base64url>" }`, both required. `trusted_roots` holds PEM text; the
client does not use the system's trusted roots. A `key` that is
missing, or a `key` or `eab` that is not valid, answers 409.

**Register request / response** (`acme_handlers.go:29`, `:34`):
```json
{ "email": "admin@example.com" }
{ "data": { "accountUrl": "...", "status": "valid", "contact": ["mailto:admin@example.com"] } }
```

### Certificates

| Method | Path | Description |
|--------|------|-------------|
| GET | `/certificates` | List certificate specs (optional `?account=` filter) |
| GET | `/certificates/{name}` | Get managed certificate info, or the configured spec when no certificate is managed yet |
| POST | `/certificates/{name}/deploy` | Deploy a managed certificate |
| POST | `/certificate/request` | Request a certificate by spec name |
| POST | `/certificate/renew` | Renew a certificate by spec name |
| POST | `/certificate/revoke` | Revoke a certificate |

Request and renew take `{ "name": "<spec>" }` (`acme_handlers.go:180`) and
return `{ subject, notBefore, notAfter }`. Revoke takes
`{ "name", "reason": <int> }` (`acme_handlers.go:239`). The request type also
has `certificate`, used only with a workflow, and `certFile`, which nothing
reads.

The list routes return a map by name: `{ "accounts": { } }` and
`{ "certificates": { } }`.

### Device (TPM)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/device/enroll` | Enroll the named device |
| POST | `/device/attest` | Attest the named device |

Both take `{ "name": "<device>" }` (`device_handlers.go:23`) and reject a
missing `name` with 400.
- Enroll returns `{ name, iakSubject, idevidSubject, idevidNotBefore, idevidNotAfter, issuingChainCount }`.
- Attest returns `{ name, subject, notBefore, notAfter }`.

There are no `/config` or `/renewal/*` routes.

## Response envelope (`handlers.go:48-51`)

```json
{ "data": { } }
{ "error": "gui/client/api: show certificate failed: ..." }
```

`data` and `error` are omitted when empty. There is no `success` field, and
`error` is a plain string.

## Origin check and CORS

The `guard` middleware (`pkg/acme/gui/guard/guard.go:101`) works as follows:

- It rejects an `Origin` whose host differs from the request `Host`.
- In-process it answers `Access-Control-Allow-Origin: *`.
- It answers `OPTIONS` with 204.
- It allows `GET, POST, PUT, DELETE, OPTIONS` and `Content-Type, Authorization`.
