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

A client answers a secret or version that is not there with
`*SecretsKeyNotFoundError`; `ErrSecretsNotFound` and
`ErrSecretsVersionNotFound` are what a `SecretsServicer` returns.

A host that runs the node in its own process gets both clients from
`HostNode.Secrets()`; see
[`../host-embedding/api.md`](../host-embedding/api.md#secrets).

The server keeps records of its own in the same system store: with
`credentials.seal_strategy: barrier` the backend credential `<name>` is the
record `xkms-backend.<name>`, and `xkms-internal.` starts the names of the
server's journals. The clients of `HostNode.Secrets()` refuse every call that
names such a record with `ErrReservedCredentialName` of
`pkg/server/credentials`, and leave them out of their lists. The check is part
of that Go client and of no listener.

## Connecting to the secrets service

`OpenSecrets(ctx, *BackendConfig)` (`sdk/go/secrets_client.go`) dials xkmsd
with the configuration of go-xkms's own client. It returns the
`SecretsClient` and the `SecretsLifecycleClient` as one value with a `Close`
method, which the program calls when it is done.

```go
secrets, err := xkms.OpenSecrets(ctx, &xkms.BackendConfig{
	Protocol:    xkms.ProtocolGRPC,
	Address:     "xkms.example.com:9443",
	TLSCAFile:   "ca.pem",
	TLSCertFile: "app.pem",
	TLSKeyFile:  "app-key.pem",
})
if err != nil {
	return err
}
defer secrets.Close()

if err := secrets.CredentialStore(ctx, "db-password", value); err != nil {
	return err
}
```

| `Protocol` | Client certificate | `JWTToken` or `Headers` |
|---|---|---|
| `ProtocolREST` | yes | refused with `ErrNotSupported` |
| `ProtocolGRPC` | yes | yes, over TLS |
| `ProtocolUnix`, or empty | yes | yes |
| `ProtocolMCP` | yes | refused with `ErrNotSupported` |
| `ProtocolQUIC`, USB, any other | `*SecretsTransportUnsupportedError` | `*SecretsTransportUnsupportedError` |

- xkmsd's REST and MCP listeners accept a session token for these verbs. The
  Go clients that `OpenSecrets` uses for REST and MCP have no place for one, so
  it refuses the token there and does not call as another caller.
- A token or a header for a network address without TLS is refused before
  anything is dialled. The Unix socket always speaks TLS.
- gRPC sends the outgoing metadata of the context a call gets. Without TLS the
  dial and every call refuse a context that has any, with the same error and
  before anything is sent.
- An empty `Address` means the protocol's default host and port with TLS, for
  REST, gRPC and MCP alike: xkmsd serves secrets on no plaintext listener.
  Without a CA file or a pin, the system's certificate authorities decide.
- A certificate without its key, or a key without its certificate, answers
  `*IncompleteTLSMaterialError`.
- The caller's tenant picks the store. A client certificate names it, so the
  certificate must carry the workload identity that xkmsd issues.

### Permissions of the secrets verbs

Each verb needs one permission in the caller's tenant. The permissions are
go-qrdb's.

| Verb | Method | Permission |
|---|---|---|
| put | `CredentialStore` | `credentials:store` |
| get | `CredentialRetrieveBuffer` | `credentials:retrieve` |
| get a version | `CredentialRetrieveVersionBuffer` | `credentials:retrieve_version` |
| submit | `CredentialSubmit` | `credentials:submit` |
| list names | `CredentialList` | `credentials:list` |
| list migration conflicts | `CredentialMigrationConflicts` | `credentials:list` |
| list versions | `CredentialListVersions` | `credentials:list_versions` |
| describe | `CredentialDescribe` | `credentials:list_versions` |
| set metadata | `CredentialSetMetadata` | `credentials:store` |
| rotate, set or read the rotation policy | `CredentialRotate`, `CredentialSetRotationPolicy`, `CredentialRotationPolicy` | `credentials:rotate` |
| resolve a migration conflict | `CredentialResolveMigrationConflict` | `credentials:rotate` |
| remove versions past their grace period | `CredentialGCExpired` | `credentials:gc_expired` |
| read the storage strategy | `CredentialStrategy` | `credentials:strategy` |
| delete, undelete, destroy versions, purge | `CredentialSoftDelete`, `CredentialUndelete`, `CredentialDestroyVersions`, `CredentialDelete` | `credentials:delete` |

### How an answer looks over the network

| Condition | In process | REST | gRPC / Unix | MCP |
|---|---|---|---|---|
| the permission is missing | `ErrSecretsAuthorizationDenied` | status 403 | code 7, `PermissionDenied` | code -32003 |
| the version is destroyed | `ErrSecretsVersionDestroyed` | `*SecretsKeyNotFoundError` | `*SecretsKeyNotFoundError` | `*SecretsKeyNotFoundError` |

The three network refusals are the `StatusCode` of go-qrdb's
`transport.RequestError`. `errors.Is` with `ErrSecretsAuthorizationDenied` does
not match them. Over MCP the error that has the code is wrapped in another
`RequestError`.

## Pagination

`SealStoreList` returns all names. The platform secret set is small by
construction — this is not a general secret manager.

## Versioning and deprecation

`/api/v1/platform/*`. Nothing deprecated. The gRPC methods are part of
`xkms.v1.KeystoreService`.

`Put` over an existing name overwrites with a fresh seal; there is no version
history and no API to retrieve a previous value.
