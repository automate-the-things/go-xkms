# ACME GUIs — API Reference

> **Status: NORMATIVE** · Feature: `acme` · Repo: `go-xkms` · Last verified: 2026-12-27

The ACME GUIs talk to Go only over HTTP `fetch()`. Two routers serve them:

| Router | Package | Hosts |
|--------|---------|-------|
| Admin router | `pkg/acme/gui/admin/api` | `xkmsctl acme gui` (in-process) |
| Client router | `pkg/acme/gui/client/api` | `trusted-acme-client` desktop (in-process), `trusted-acme-client serve` (network) |

On `xkmsd`, the admin app at `/admin-ui` calls the server's own ACME admin
API, which serves the same paths; see
[acme-issuance/api.md](../acme-issuance/api.md).

Both routers sit behind the same origin check (see
[Origin check and CORS](#origin-check-and-cors)) and read no auth or tenant
headers themselves.

## Admin API

`adminapi.NewRouter(client trustedca.Client, logger, opts...)` builds a
`gorilla/mux` router. The admin desktop builds it with
`adminapi.WithInProcessTransport()`.

The router serves the ACME admin API's own paths: CA-wide views under
`/admin` and tenant management under `/api/v1/tenants`. The admin app's
client (`pkg/acme/web/packages/admin/src/lib/api/admin-api.ts`) calls these
paths, so one bundle runs against this router and against `xkmsd`. A test
(`pkg/acme/gui/admin/spa_routes_test.go`) fails if the app calls a path the
router does not serve, or the router serves a path the app never calls.

Two app calls have no route on the desktop router, because the SDK client
has no operation for them: `GET /admin/audit` (Audit Log view) and
`PUT /api/v1/tenants/{id}/default-intermediate-ca`. On the desktop they
answer 404. `xkmsd` serves the second; it has the audit route, but configures no
audit source for it, so the route answers 501.

### Status

| Method | Path | Description |
|--------|------|-------------|
| GET | `/admin/status` | CA server status |
| GET | `/admin/stats` | Certificate, account and order statistics |

### Certificates

| Method | Path | Description |
|--------|------|-------------|
| GET | `/admin/certificates` | List certificates (paginated) |
| GET | `/admin/certificates/{serial}` | Get a certificate by serial number |
| POST | `/admin/certificates/{serial}/revoke` | Revoke a certificate |

List query parameters (certificates, accounts, orders): `page` (default 1),
`per_page` (default 20), `status`. Certificates also take `expires_days`, a
positive day count that keeps only certificates expiring within it; any
other value is a 400 `VALIDATION_ERROR`.

Revoke request (the reason is optional):

```json
{ "reason": "keyCompromise" }
```

### Accounts

| Method | Path | Description |
|--------|------|-------------|
| GET | `/admin/accounts` | List ACME accounts (paginated) |
| GET | `/admin/accounts/{id}` | Get an account by ID |
| DELETE | `/admin/accounts/{id}` | Disable an account |

### Orders

| Method | Path | Description |
|--------|------|-------------|
| GET | `/admin/orders` | List orders (paginated) |
| GET | `/admin/orders/{id}` | Get an order by ID; needs `?account_id=` |

A missing `account_id` on an order lookup is a 400 `INVALID_PARAM`.

### Tenants

Paths are relative to `/api/v1`. The collection path has a trailing slash.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tenants/` | List tenants; `status` filters on `active`, `suspended` or `disabled`, 400 `INVALID_TENANT_STATUS` for any other value |
| POST | `/tenants/` | Create a tenant with its first admin |
| GET | `/tenants/{id}` | Get a tenant |
| PUT | `/tenants/{id}` | Update a tenant |
| DELETE | `/tenants/{id}` | Delete a tenant |
| PUT | `/tenants/{id}/status` | Set the tenant status: `active`, `suspended` or `disabled` |

Create tenant request:

```json
{
  "id": "acme-corp",
  "name": "ACME Corporation",
  "admin_username": "alice",
  "admin_key_fingerprint": "<64 hex characters>",
  "settings": {
    "max_certificates": 1000,
    "require_eab": true,
    "allowed_challenge_types": ["http-01", "dns-01", "device-attest-01"]
  }
}
```

`admin_username` and `admin_key_fingerprint` are required and name the
tenant's first admin. The fingerprint is the lowercase hex SHA-256 of the
admin key's DER SubjectPublicKeyInfo. `settings` is optional. A created tenant
answers 201; an ID that exists answers 409 `ALREADY_EXISTS`.

Tenant status refusals:

| Status | Code | When |
|--------|------|------|
| 400 | `INVALID_REQUEST` | The body is not valid JSON |
| 400 | `VALIDATION_ERROR` | `status` missing |
| 400 | `INVALID_TENANT_STATUS` | Not `active`, `suspended` or `disabled` |
| 403 | `FORBIDDEN` | Caller is not a platform admin |
| 404 | `NOT_FOUND` | No such tenant |
| 409 | `TENANT_STATUS_TRANSITION` | The move is not allowed from the current status |

### Tenant CAs

| Method | Path | Description |
|--------|------|-------------|
| POST | `/tenants/{id}/root-ca` | Create the tenant root CA |
| GET | `/tenants/{id}/ca-status` | Tenant CA status |
| POST | `/tenants/{id}/intermediate-cas` | Create an intermediate CA |
| PUT | `/tenants/{id}/intermediate-cas/{caId}/status` | Change an intermediate CA's status |

### Tenant EAB credentials

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tenants/{id}/eab` | List EAB credentials (`page`, `per_page`, `status`, `purpose`) |
| POST | `/tenants/{id}/eab` | Create an EAB credential |
| DELETE | `/tenants/{id}/eab/{eabId}` | Delete an EAB credential |

### Tenant roles

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tenants/{id}/roles` | List roles |
| POST | `/tenants/{id}/roles` | Create a role |
| GET | `/tenants/{id}/roles/{roleId}` | Get a role |
| PUT | `/tenants/{id}/roles/{roleId}` | Update a role |
| DELETE | `/tenants/{id}/roles/{roleId}` | Delete a role |

### Tenant users

| Method | Path | Description |
|--------|------|-------------|
| GET | `/tenants/{id}/users` | List users |
| POST | `/tenants/{id}/users` | Create a user |
| GET | `/tenants/{id}/users/{userId}` | Get a user |
| PUT | `/tenants/{id}/users/{userId}` | Update a user |
| DELETE | `/tenants/{id}/users/{userId}` | Delete a user |

### Admin response envelope

`data`, `error` and `pagination` are omitted when empty:

```json
{ "success": true, "data": { }, "pagination": { } }
{ "success": false, "error": { "code": "NOT_FOUND", "message": "..." } }
```

A list answers `{ "success": true, "data": [ ... ], "pagination": { } }`. The
shared app client hands a list to its caller with the envelope intact, and
unwraps `data` only for a single object.

Error codes the admin router returns: `INVALID_ID`, `INVALID_REQUEST`,
`INVALID_PARAM`, `VALIDATION_ERROR`, `NOT_FOUND`, `ALREADY_EXISTS`,
`FORBIDDEN`, `INVALID_TENANT_STATUS`, `TENANT_STATUS_TRANSITION`,
`INTERNAL_ERROR`, and `FORBIDDEN_ORIGIN` from the origin check.

## Client API

`clientapi.NewRouter(wf workflow.Workflow, service *service.Service, logger,
opts...)` serves these routes under `/api/v1`. The desktop app runs it
in-process with no port bound. `trusted-acme-client serve` serves the same
router over TCP and TLS. Both pass no workflow.

### Accounts

| Method | Path | Description |
|--------|------|-------------|
| GET | `/accounts` | List configured accounts |
| POST | `/accounts` | Add an account to the running process |
| GET | `/accounts/{name}` | Get an account |
| DELETE | `/accounts/{name}` | Remove an account |
| POST | `/account/register` | Register through the workflow; 400 in both hosts, which have none |

Add account request (`name`, `email` and `directory` are required, 400
without them):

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

A created account answers 201; a name that is already configured answers 409.
The account is not written to the config file, so it is gone after a restart.

`key` is needed, with `algorithm` and `store`. Send
`eab` only when the CA requires external account binding: `{ "kid": "...",
"hmac_key": "<base64url>" }`, both required. `trusted_roots` holds PEM text; the
client does not use the system's trusted roots. A `key` that is
missing, or a `key` or `eab` that is not valid, answers 409.

Register request and response:

```json
{ "email": "admin@example.com" }
{ "data": { "accountUrl": "...", "status": "valid", "contact": ["mailto:admin@example.com"] } }
```

### Certificates

| Method | Path | Description |
|--------|------|-------------|
| GET | `/certificates` | List configured certificate specs (optional `?account=` filter) |
| GET | `/certificates/{name}` | Get one managed certificate, or its spec when none is managed yet |
| POST | `/certificates/{name}/deploy` | Deploy a managed certificate |
| POST | `/certificate/request` | Request a certificate by spec name |
| POST | `/certificate/renew` | Renew a certificate by spec name |
| POST | `/certificate/revoke` | Revoke a certificate |

Request and renew take `{ "name": "<spec>" }` and return
`{ "subject", "notBefore", "notAfter" }`. Revoke takes `name` and an integer
`reason`. A managed certificate has `name`, `subject`, `account`, `issuedAt`,
`expiresAt` and `deployedAt`. The list routes return a map by name:
`{ "accounts": { } }` and `{ "certificates": { } }`.

### Device (TPM)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/device/enroll` | Enroll the named device |
| POST | `/device/attest` | Attest the named device |

Both take `{ "name": "<device>" }` and refuse a missing `name` with 400.

- Enroll returns `{ name, iakSubject, idevidSubject, idevidNotBefore, idevidNotAfter, issuingChainCount }`.
- Attest returns `{ name, subject, notBefore, notAfter }`.

There are no `/config` or `/renewal/*` routes.

### Client response envelope

```json
{ "data": { } }
{ "error": "gui/client/api: show certificate failed: ..." }
```

`data` and `error` are omitted when empty. There is no `success` field, and
`error` is a plain string.

## Origin check and CORS

The `pkg/acme/gui/guard` middleware wraps both routers:

| Transport | Origin rule | `Access-Control-Allow-Origin` |
|-----------|-------------|-------------------------------|
| In-process (desktop) | Every origin is accepted | `*` |
| Network (`trusted-acme-client serve`) | The `Origin` host must equal the request `Host` (case-insensitive); an opaque or unparsable origin is refused | the request origin |

- A request with no `Origin` header passes.
- A refused origin gets 403 in the router's own envelope: code
  `FORBIDDEN_ORIGIN` from the admin router, the error string
  `gui/guard: forbidden origin: <origin>` from the client router.
- The client router registers `OPTIONS` on each of its routes and answers it
  with 204 after the check. The admin router registers no `OPTIONS` route: such
  a request matches no route, does not reach the guard and gets no 204.
- Allowed methods: `GET, POST, PUT, DELETE, OPTIONS`. Allowed headers:
  `Content-Type, Authorization`. A response to a request with an `Origin`
  carries `Vary: Origin`.

`xkmsd` does not use this guard for `/admin-ui`; its own middleware applies.

## Where to go next

- [user.md](user.md) — what each view does with these routes
- [architecture.md](architecture.md) — how the hosts mount the routers
- [acme-issuance/api.md](../acme-issuance/api.md) — the ACME protocol and admin API on `xkmsd`
