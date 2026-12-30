# Platform Secrets — API

> **Status: NORMATIVE** · Feature: `platform-secrets` · Repo: `go-xkms` · Last verified: 2026-12-29

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

REST routes live under `/api/v1/platform` (`pkg/api/rest/routes.go`), carry
the `keys:*` pairs, and are mounted whenever an `XKMSService` is composed
(`pkg/api/rest/server.go`, the `platformHandlers` wiring).

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC | MCP tool (`xkms_v1_KeystoreService_`) | Embedded (`SealStoreServicer.`) |
|---|---|---|---|---|---|
| Put secret | `PUT /api/v1/platform/secrets/{name}` | `SealStorePut` | same as REST | `SealStorePut` | `SealStorePut` |
| Get secret | `GET /api/v1/platform/secrets/{name}` | `SealStoreGet` | same as REST | `SealStoreGet` | `SealStoreGet` |
| Delete secret | `DELETE /api/v1/platform/secrets/{name}` | `SealStoreDelete` | same as REST | `SealStoreDelete` | `SealStoreDelete` |
| List secret names | `GET /api/v1/platform/secrets` | `SealStoreList` | same as REST | `SealStoreList` | `SealStoreList` |
| Reseal a secret | `POST /api/v1/platform/secrets/{name}/reseal` | `SealStoreReseal` | same as REST | `SealStoreReseal` | `SealStoreReseal` |
| Store status | `GET /api/v1/platform/status` | `SealStoreStatus` | same as REST | `SealStoreStatus` | `SealStoreStatus` |

Every transport reaches the store only through the `XKMSService` methods
(`pkg/xkms/servicer_seal_store.go`): REST `pkg/api/rest/seal_store_handlers.go`,
gRPC/Unix `pkg/api/grpc/service_seal_store.go`, MCP
`pkg/api/mcp/handlers_seal_store.go`. The USB transport (a seventh,
product-specific transport) proxies the same six methods to the phone's
embedded xkmsd (`pkg/api/transport/usb/transport.go`).

xkmsd serves one MCP tool per gRPC method. The JSON-RPC methods
`sealStore.put`, `.get`, `.delete`, `.list`, `.reseal` and `.status`
(`pkg/api/mcp/server.go:499-504`) are for a program that embeds `pkg/api/mcp`;
xkmsd does not register them as tools. The embedded service of `sdk/go`
installs no platform store, so all six methods return `xkms.ErrNotConfigured`
there.

A secret name is one path segment on REST. A name that contains `/`, such as
the well-known `platform/pkcs11-pin`, is refused with `400` when the slash is
escaped (`pkg/api/rest/decoded_path.go`). Use gRPC or the Unix socket for such
a name.

## Platform scope

The store holds platform-global secrets -- the backend credentials live under
`credentials/<name>` (`pkg/server/credentials/service.go`) -- so every
operation is refused to a tenant-scoped caller, including a tenant-local
Admin whose `keys:*` grants pass the RBAC gate (go-xkms#1226). Each service
method checks `qrdbsdk.IdentityIsSystemTenant` before touching the store
(`pkg/xkms/servicer_seal_store.go:50,68,93,112,130,149`). The refusal reads
exactly as a missing tenant:

| Transport | Answer | Mapping site |
|---|---|---|
| REST | `404`, `{"error":"<unknown-tenant message>"}` | `pkg/api/rest/seal_store_handlers.go:268` |
| gRPC / Unix | `codes.NotFound` | `pkg/api/apierrors/tables.go:63` |
| MCP | `JSONRPCCodeNotFound` | `pkg/api/apierrors/tables.go:63` |

Only a platform (system-tenant) identity, or an in-process caller with no
identity, reaches the store.

## The backend-credential namespace

The `credentials/` namespace is not part of platform secrets (go-xkms#1465).
A backend credential's value is write-only: only the credentials service
reads it, in process. So Put, Get, Delete and Reseal refuse a name inside the
namespace with `xkms.ErrReservedSecretName`, before the store is touched, and
List and Status leave those names out
(`pkg/xkms/servicer_seal_store.go:59,77,102,123,139,159`). The name is cleaned
first, so `x/../credentials/db` is refused too
(`credentials.InNamespace`, `pkg/server/credentials/service.go`).

| Transport | Answer | Mapping site |
|---|---|---|
| REST | `403`, `{"error":"Secret name is reserved for backend credentials"}` | `pkg/api/rest/seal_store_handlers.go:262` |
| gRPC / Unix | `codes.PermissionDenied` | `pkg/api/apierrors/tables.go:58` |
| MCP | `ErrCodeForbidden` | `pkg/api/apierrors/tables.go:58` |

Embedded and USB return the service's error as is. Credential names are
listed through the credential API (`xkmsctl credential list`), never here.

## Request and response schemas

`pkg/api/transport/types.go`: `SealStorePutRequest`, `SealStoreGetRequest`,
`SealStoreGetResponse`, `SealStoreDeleteRequest`, `SealStoreListResponse`,
`SealStoreResealRequest`, `SealStoreStatusResponse`.

Values are opaque bytes, base64-encoded in JSON. REST has its own response
types (`pkg/api/rest/seal_store_handlers.go`): put and reseal answer `name` and
`message`, delete answers `message`, list answers `names` and `total`, and
status answers `available`, `names` and `total`.

The gRPC status response carries `secret_count` and `secret_names`. The Go REST
and QUIC clients decode the REST status body into that same shape, whose field
names differ, so `SecretCount` is 0 and `SecretNames` is empty there; use
`SealStoreList` for the names. The service never fills `SealerID`.

`SealStoreListResponse` carries **names only** —
listing never returns values, and names are not treated as secret.

Note the shape difference between the layers: the Go `PlatformStore` interface
has `Exists(ctx, name)`, the transport has `SealStoreStatus(ctx)`. They answer
different questions — per-name presence versus store state — and are not
substitutes.

## Status and error mapping

| Condition | REST | gRPC / Unix |
|---|---|---|
| success | 200 | `OK` |
| body not JSON, `secret` empty or not base64 (put) | 400 | — |
| `ErrInvalidSecretName` | 400 | `InvalidArgument` |
| `ErrReservedSecretName` | 403 | `PermissionDenied` |
| `ErrSecretNotFound`, also when a reseal finds no secret | 404 | `NotFound` |
| sealed value cannot be opened in the current platform state | **500** | `Internal` |
| `ErrResealFailed` for any other cause | 500 | `Internal` |
| tenant-scoped caller (platform scope) | 404 with the unknown-tenant message | `NotFound` |
| no platform store composed on the service | 503 | `Unavailable` |
| no `XKMSService` composed | route absent (404) | — |

The 404-versus-500 distinction is the important one. A TPM-sealed secret that
will not open because the PCRs changed is **not** a missing secret, and a client
that collapses the two will report a state change as a configuration error.
The REST body of the 500 is a fixed text (`Failed to retrieve secret`); the
cause is not in it.

## Sealing is the backend's, not the route's

These routes call `PlatformStore`, which delegates to its `storage.Backend`. On
a `sealed.Backend` values are sealed by its sealer; on a plain file or memory
backend they are stored as-is. xkmsd always composes the store on a
`sealed.Backend`, with the sealer `credentials.seal_strategy` names. **The API surface is identical
either way**, so no response tells a client whether the deployment it is talking
to actually seals anything. That is a server configuration fact, not an API one.

## The secrets service in Go

A Go program names the secrets service through `sdk/go`
(`sdk/go/secrets.go`). Every name is an alias of go-qrdb's: the records rest
in go-qrdb's credential store, not in the platform store the routes above
serve.

| Name | What it is |
|---|---|
| `SecretsClient` | store, read, list, rotate and delete a secret and its versions |
| `SecretsLifecycleClient` | soft-delete, undelete, destroy versions, metadata, describe |
| `SecretsServicer`, `SecretsLifecycleServicer` | the same verbs as go-qrdb's service side declares them |
| `SecretsBuffer` | the protected memory a value comes back in; call `Destroy` when done |
| `Secrets*Request`, `Secrets*Response` | the requests and answers of the two clients |
| `ErrSecrets*`, `Secrets*Error` | go-qrdb's errors, for `errors.Is` and `errors.As` |
| `OpenSecrets`, `SecretsConn` | both clients over a connection to a node (`sdk/go/secrets_client.go`) |

A client answers a secret or version that is not there with
`*SecretsKeyNotFoundError`; `ErrSecretsNotFound` and
`ErrSecretsVersionNotFound` are what a `SecretsServicer` returns.

A host that runs the node in its own process gets both clients from
`HostNode.Secrets()`; see
[`../host-embedding/api.md`](../host-embedding/api.md#secrets).

### From another process

`OpenSecrets(ctx, *BackendConfig)` connects to the node's own listeners and
returns a `SecretsConn`: both clients and `Close`.

```go
conn, err := xkms.OpenSecrets(ctx, &xkms.BackendConfig{
	Protocol:    xkms.ProtocolGRPC,
	Address:     "keys.example.com:9443",
	TLSCAFile:   "ca.pem",
	TLSCertFile: "app.pem",
	TLSKeyFile:  "app-key.pem",
})
if err != nil {
	return err
}
defer conn.Close()

value, err := conn.CredentialRetrieveBuffer(ctx, "billing/smtp")
if err != nil {
	return err
}
defer value.Destroy()
```

| `Protocol` | `Address` | Client certificate | `JWTToken` |
|---|---|---|---|
| `rest` | host and port, or an `https` URL | yes | refused |
| `grpc` | host and port | yes | yes |
| `unix`, and an empty protocol | the socket's path | yes | yes |
| `mcp` | host and port, or an `https` URL; `/mcp` when it has no path | yes | refused |

- **TLS always**, the Unix socket included. An address with another scheme is
  refused with `*SecretsPlaintextError`. Without a CA file, `TLSConfig` or
  `SPKIPin` the system roots verify the server.
- **A field that cannot be carried is refused**, not left out:
  `*SecretsFieldUnsupportedError` for `JWTToken` over `rest` and `mcp`, whose
  go-qrdb clients take no token, and for `Headers` on every protocol.
- **Another protocol**, QUIC included, is refused with
  `*SecretsTransportUnsupportedError`, which matches `ErrUnsupportedProtocol`.
- **A connection that fails** is a `*SecretsConnectError` around the cause.

A connection grants nothing: go-qrdb checks the caller's `credentials:*`
permission in the caller's own tenant on each call. Two tenants may each have
a secret of the same name, and neither sees the other's.

What a call answers over a connection:

| Case | Answer |
|---|---|
| no such secret or version | `*SecretsKeyNotFoundError`; over `mcp` a request error with "not found" |
| the caller lacks the permission | a request error with "permission denied"; it does not match `ErrSecretsAuthorizationDenied` |
| the secret is soft-deleted | a request error with "credential is deleted", until it is undeleted |
| the version is destroyed | an error; no undelete brings the value back |

The server keeps records of its own in the same system store: with
`credentials.seal_strategy: barrier` the backend credential `<name>` is the
record `xkms-backend.<name>`, and `xkms-internal.` starts the names of the
server's journals. The clients of `HostNode.Secrets()` refuse every call that
names such a record with `ErrReservedCredentialName` of
`pkg/server/credentials`, and leave them out of their lists. The check is part
of that Go client and of no listener, so a `SecretsConn` does not have it.

## Pagination

`SealStoreList` returns all names. The platform secret set is small by
construction — this is not a general secret manager.

## Versioning and deprecation

`/api/v1/platform/*`. Nothing deprecated. The gRPC methods are part of
`xkms.v1.KeystoreService`.

`Put` over an existing name overwrites with a fresh seal; there is no version
history and no API to retrieve a previous value.
