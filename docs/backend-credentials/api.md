# Backend Credentials — API

> **Status: NORMATIVE** · Feature: `backend-credentials` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped". Every transport goes through the
`XKMSService` methods (`pkg/xkms/servicer_credentials.go`).

## Capability matrix

| Capability | REST | gRPC | Unix client | QUIC | MCP | Embedded | TS SDK |
|---|---|---|---|---|---|---|---|
| Submit | `POST /api/v1/credentials/submit` | **not supported** | **not supported** | same as REST | **not supported** | `SubmitCredential` | `CredentialsClient.submit` |
| Strategy | `GET /api/v1/credentials/strategy` | `GetCredentialStrategy` | **not supported** | same as REST | `xkms_v1_KeystoreService_GetCredentialStrategy` | `GetCredentialStrategy` | `CredentialsClient.strategy` |
| List names | `GET /api/v1/credentials` | — | — | — | — | — | — |

Sources:

- **REST routes:** `pkg/api/rest/routes.go:581-583`. They are mounted when
  an `XKMSService` is composed (`pkg/api/rest/server.go:478`).
- **Go SDK interface:** `transport.CredentialManagementService`, which has
  submit and strategy only (`pkg/api/transport/client.go:662-668`).
- **REST client:** `pkg/api/transport/rest/transport.go:2967`, `:2986`.
- **Unix client:** both methods return `ErrNotSupported`
  (`pkg/api/transport/unix/transport.go:2897`, `:2906`). The socket serves the
  gRPC `KeystoreService`, so a gRPC client on the socket can call
  `GetCredentialStrategy`.
- **QUIC client:** `pkg/api/transport/quic/transport.go:2950`, `:2969`.
  The QUIC client sends the same REST paths.
- **gRPC:** `KeystoreService` has the `GetCredentialStrategy` RPC
  (`pkg/api/grpc/service_credentials.go:33`) and no submit RPC. The client's
  `SubmitCredential` returns `ErrNotSupported`
  (`pkg/api/transport/grpc/transport.go:2183`, `:2192`).
- **MCP:** xkmsd serves one tool per `KeystoreService` RPC
  (`pkg/apimodule/module_mcp.go:39-50`), so Strategy has a tool and Submit
  has none. The client's `SubmitCredential` returns `ErrNotSupported`
  (`pkg/api/transport/mcp/transport.go:1320`). The JSON-RPC methods
  `credentials.submit` and `credentials.strategy` exist in `pkg/api/mcp`
  (`server.go:441-442`), but xkmsd does not register them as tools.
- **Embedded client:** `pkg/api/transport/embedded/transport.go:1432`,
  `:1440`.
- **TS SDK:** `sdk/ts/src/clients/credentials.ts:24-36`.

Listing has a REST route and nothing else. There is no gRPC RPC and no MCP
method for it, and `transport.CredentialManagementService` has no list
method, so no Go client (REST, Unix, QUIC, gRPC, MCP or embedded) and no TS
SDK method calls it. The route table records this
(`pkg/api/rest/routes.go:573-579`). `xkmsctl credential list` sends the REST
request itself (`cmd/xkmsctl/credential.go:239`).

## Authorization

| Operation | REST | gRPC and `pkg/api/mcp` | Scope |
|---|---|---|---|
| Submit | `credentials:submit` (`routes.go:581`) | no RPC; `credentials:submit` (`pkg/api/mcp/server.go:441`) | platform only |
| Strategy | `credentials:strategy` (`routes.go:582`) | `credentials:strategy` (`pkg/api/grpc/service_credentials.go:34`, `pkg/api/mcp/server.go:442`) | platform only |
| List | `credentials:strategy` (`routes.go:583`, #2451; reuses the pair, no new one) | — | platform only |

The constants are `auth.ResourceCredentials`, `auth.ActionSubmit` and
`auth.ActionStrategy` (`pkg/auth/permissions.go:108`, `:341-342`). Both pairs
are self-scoped in go-qrdb, so a tenant's Admin holds them and passes the
gate. The platform-only check is `qrdbsdk.IdentityIsSystemTenant`, in
Submit, Strategy and List (`pkg/xkms/servicer_credentials.go:35`, `:67`,
`:97`): the seal and credential strategy, like the stored credentials, is
platform-global state, refused to a tenant. For which roles hold these pairs, see [`../rbac/`](../rbac/).

`credentials:strategy` grants two reads. On
`GET /api/v1/credentials/strategy` it returns the configured seal strategy,
whether auto-unseal is available and, when set, the backend PIN strategy; it
never names a stored credential. On `GET /api/v1/credentials` it lists the
names of the stored credentials, never their values. Both answer a platform
(system-tenant) caller only; a tenant-scoped caller that passes the gate gets
`404` from either. Grant it knowing it permits both.

The gate runs first. A caller without the route's pair gets `403` (REST), `PermissionDenied` (gRPC) or a
permission error (MCP), whatever its tenant. Both pairs are self-scoped in
go-qrdb (not `ScopeCross`; see
[`../rbac/architecture.md`](../rbac/architecture.md#permission-tenancy-scopes)),
so the gate passes a tenant-scoped caller whose role holds them, and a
tenant's Admin does. On Submit, such a caller reaches the platform-only check
and gets the not-found answer in the table under Errors. A system-tenant
caller that holds the pair is served. `TestCredentialRoutes_WireAnswersWithPinnedAuthorizer`
(`pkg/api/rest/credentials_scope_authz_test.go`) drives these answers through
a go-qrdb node's own authorizer.

## Bodies

`POST /api/v1/credentials/submit`:

```json
{"name": "pkcs11-user-pin", "value": "<base64 of the raw value>"}
```

Response: `{"status": "accepted"}`.

`GET /api/v1/credentials/strategy`: `{"strategy": "manual", "auto_unseal": false}`,
plus `backend_pin_strategy` (`tpm2`, `sealed` or `manual`) when a PKCS#11
backend is enabled.

`GET /api/v1/credentials`: `{"names": ["pkcs11-user-pin"]}`. An empty store
returns `[]`, never `null` (`pkg/api/rest/handlers_credentials.go:184-188`).

Sources: `pkg/api/transport/types_init.go:18-36` and
`pkg/api/rest/handlers_credentials.go:49-74`. `value` is standard base64 and
the service decodes it (`pkg/xkms/servicer_credentials.go:45-48`).

## Errors

| Condition | REST | `pkg/api/mcp` | Source |
|---|---|---|---|
| Body not JSON, or `name`/`value` empty | 400 | invalid params | `handlers_credentials.go:118-131`; MCP `pkg/api/mcp/handlers_credentials.go:40-41` |
| `value` not base64 | 400 | invalid params | `xkms.ErrInvalidEncoding`: `handlers_credentials.go:90`, MCP `:55` |
| `name` starts with `xkms-internal.`, which is reserved for the server | 400 | internal error | `credentials.ErrReservedCredentialName`: `handlers_credentials.go:89`; no entry in the MCP table |
| `name` is the backend PIN credential and the PIN is held in TPM custody | 500 | internal error | `ErrBackendPINCredentialInTPMCustody` (`pkg/server/backend_pin.go:58`) |
| `manual` name already submitted | 409 | duplicate | `ErrCredentialAlreadySubmitted`: `handlers_credentials.go:87`, MCP `:42` |
| Caller lacks the route's permission pair (checked first) | 403 | permission denied | the route gate (`routes.go:581-583`); MCP `pkg/api/mcp/server.go:441-442` |
| Not found, or a tenant-scoped caller that passes the gate on Submit, Strategy or List | 404 | not found | `handlers_credentials.go:86`, `:94`; MCP `:43`, `:48` |
| No credential service wired | 503 | service unavailable | `xkms.ErrNotConfigured`: `handlers_credentials.go:91`, MCP `:56` |
| Anything else | 500 | internal error | `handlers_credentials.go:193-201`; MCP `:63-73` |

In the REST rows, `handlers_credentials.go` means
`pkg/api/rest/handlers_credentials.go`. gRPC `GetCredentialStrategy` answers
`NotFound` to a tenant-scoped caller, `Unavailable` when no credential service
is wired and `Internal` for anything else
(`pkg/api/grpc/service_credentials.go:42-50`).
