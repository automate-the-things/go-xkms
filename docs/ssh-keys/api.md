# SSH Keys, Known Hosts & Authorized Keys — API

> **Status: NORMATIVE** · Feature: `ssh-keys` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport model: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped". Unlike FROST and the PKCS#11 backend,
this feature needs no build tag and no backend-specific daemon
configuration — see [`architecture.md`](architecture.md). Every route below
is compiled into every `xkmsd` build and is registered only when
`s.sshHandlers != nil` (the `hasSSH` gate, `pkg/api/rest/routes.go:654`);
otherwise the server does not serve it. `sshHandlers` is built only when the REST
config carries an SSH client (`cfg.SSHClient != nil`,
`pkg/api/rest/server.go:422`).

Permission: each route gates on its own `qrdbsdk.PermissionSSH*` permission
(`pkg/api/rest/routes.go:658-677`) — `ssh:read` to read, `ssh:write` to
create, `ssh:delete` to remove, the same pairs the MCP `ssh.*` methods
(`pkg/api/mcp/server.go:590-608`) and the gRPC `qrdb.v1.permission` options
(`pkg/api/grpc/proto/xkmsv1/xkms.proto:1312-1374`) carry. Signing is `ssh:write` on
every transport: REST (`pkg/api/rest/routes.go:664`), MCP `ssh.keys.sign`
and gRPC `SSHSign`. Before go-xkms#1230 every REST route, delete and import
included, gated on the single `ssh:use`.

Any request addressing `scope=service`, on every transport, additionally
requires `ssh:service`; without it the request answers exactly as a missing
asset. A `scope=user` address is reachable only by the owning subject, a
system-tenant caller included.

**Owner binding (every transport).** The permission admits the operation,
not the asset: `auth.Authorizer` binds the caller's own tenant as the
target, so it cannot see the `scope`/`owner` a request names. The SSH
service every transport is wired with (`pkg/ssh/tenancy`, built by
`pkg/server/server.go:679-709`) binds them instead
(`pkg/ssh/tenancy/client.go:199-215,278-315`):

| Scope | A caller may address |
|---|---|
| `tenant` | only `owner` = its own tenant ID |
| `user` | only `owner` = its own subject |
| `service` | any workload ID as `owner`, in its own tenant, when it holds `ssh:service` |

Every caller is bound this way, a system-tenant caller included — there is
no platform reach (go-xkms#1406). A request with no identity owns nothing and is refused the same way
(the refusal's `Cause` is a `*scope.UnauthenticatedError`), except that the
REST listings answer it `401` before anything is read. A request for an asset the
caller does not own answers exactly as a missing asset does — REST `404`,
gRPC `NotFound`, MCP `JSONRPCCodeNotFound`, with the genuine-miss body
(`pkg/ssh/tenancy/errors.go:44-75`). That includes writes: a `generate`,
`import`, known-hosts `add` or authorized-keys `add` under a foreign owner is
the not-found answer for the address it names, and nothing is written or
generated (`pkg/ssh/tenancy/ops.go:38-63,161-173,251-263`). Listings return
only what the caller owns, whatever `scope`/`owner` filters they carry
(`pkg/ssh/tenancy/ops.go:81-97`).

## REST (`pkg/api/rest/handlers_ssh.go`, base path `/xkms/v1/ssh`)

Note the base path: SSH uses `/xkms/v1/ssh`, not the `/api/v1` prefix the
generic key/FROST routes use (`pkg/api/rest/routes.go:656`).

| Method | Path | Client call | Permission |
|---|---|---|---|
| `POST` | `/keys` | `Keys().Generate` | `ssh:write` |
| `POST` | `/keys/import` | `Keys().Import` | `ssh:write` |
| `GET` | `/keys` | `Keys().List` | `ssh:read` |
| `GET` | `/keys/{scope}/{owner}/{name}` | `Keys().Get` | `ssh:read` |
| `DELETE` | `/keys/{scope}/{owner}/{name}` | `Keys().Delete` | `ssh:delete` |
| `GET` | `/keys/{scope}/{owner}/{name}/public` | `Keys().ExportPublic` | `ssh:read` |
| `POST` | `/keys/{scope}/{owner}/{name}/sign` | `Keys().Signer` (one signature) | `ssh:write` |
| `GET` | `/caller/keys/{scope}/{name}` | `Keys().Get` with no owner | `ssh:read` |
| `GET` | `/caller/keys/{scope}/{name}/public` | `Keys().ExportPublic` with no owner | `ssh:read` |
| `POST` | `/caller/keys/{scope}/{name}/sign` | `Keys().Signer` with no owner (one signature) | `ssh:write` |
| `POST` | `/known-hosts` | `KnownHosts().Add` | `ssh:write` |
| `GET` | `/known-hosts` | `KnownHosts().List` | `ssh:read` |
| `DELETE` | `/known-hosts/{host}` | `KnownHosts().Remove` | `ssh:delete` |
| `POST` | `/known-hosts/{host}/verify` | `KnownHosts().Verify` | `ssh:read` |
| `POST` | `/authorized-keys` | `AuthorizedKeys().Add` | `ssh:write` |
| `GET` | `/authorized-keys` | `AuthorizedKeys().List` | `ssh:read` |
| `GET` | `/authorized-keys/{scope}/{owner}/{name}` | `AuthorizedKeys().Get` | `ssh:read` |
| `DELETE` | `/authorized-keys/{scope}/{owner}/{name}` | `AuthorizedKeys().Remove` | `ssh:delete` |
| `POST` | `/authorized-keys/emit` | `AuthorizedKeys().Emit` | `ssh:read` |
| `POST` | `/authorized-keys/verify` | `AuthorizedKeys().Verify` | `ssh:read` |

The table is pinned by `pkg/api/rest/server_ssh_authz_test.go`: every route
is refused without its grant, admitted with it alone, and refused to a caller
holding every other `ssh:*` action. `pkg/api/rest/ssh_api_doc_test.go` fails
when a registered SSH route is missing from it.

The `/caller/keys/...` routes are the owner-omitted form of the three key
lookups (#2284): they carry no owner segment, so the server resolves a
user-scope owner to the authenticated caller, as it does for an empty owner on
gRPC and MCP (`keyLookupOwner`, `pkg/api/rest/handlers_ssh.go`). Every owner
segment on `/keys/{scope}/{owner}/{name}`, `~` included, is an explicit owner.
The Go and TypeScript SDKs call them when `GetKeyRequest.Owner` is empty.

### `Key` (response shape for generate/import/get/list)

```jsonc
{"scope": "user", "owner": "alice", "name": "laptop", "algorithm": "ed25519",
 "public_key": "ssh-ed25519 AAAA... laptop", "fingerprint": "SHA256:...",
 "created_at": "2026-09-24T00:00:00Z", "comment": "",
 "backend": "tpm2", "backend_key_id": "ssh-user-alice-laptop"}
```

`backend`/`backend_key_id` are empty for a software-sealed key and set for a
backend-backed one (`sdk/go/client/ssh/types.go:52-62`).

### Sign request body

Both the REST sign route and the MCP `ssh.keys.sign` method take a `digest`
field and an optional `algorithm` field
(`{"digest": "<base64 bytes>", "algorithm": "rsa-sha2-256"}`; `digest` is
`[]byte` over JSON): despite its name, `digest` holds the exact message
bytes the peer will pass to `ssh.PublicKey.Verify`
(`pkg/api/rest/handlers_ssh.go:508`: "Digest is the raw bytes to sign";
`pkg/api/mcp/handlers_ssh.go:196-201`). Both endpoints hand those bytes to
`sdkssh.SignWithAlgorithm` (`sdk/go/client/ssh`), and the SSH signer hashes them itself — SHA-256 for
`rsa-sha2-256`, SHA-512 for `rsa-sha2-512`, the curve's hash for ECDSA — so a
caller must **not** prehash them: a prehashed SSH authentication payload is
signed as a double hash the peer cannot verify. `xkmsctl ssh keys sign
--data` passes the raw string through unhashed in the same way.

`algorithm` is the SSH signature algorithm to sign with
(`pkg/api/rest/handlers_ssh.go:511-512`, `pkg/api/mcp/types_ssh.go:25-26`).
When it is omitted or empty, the key signs with its type's default
algorithm (the signer's plain `Sign`, `sdk/go/client/ssh/algorithm.go:83-93`).
The default of an RSA key is `ssh-rsa`, so the SHA-1 rule below applies to a
request without `algorithm` too: an RSA caller names `rsa-sha2-256` or
`rsa-sha2-512`.
When it is set, the key must be able to sign with it: an RSA key accepts
`rsa-sha2-512`, `rsa-sha2-256` and `ssh-rsa`; any other key accepts only its
own type, for example `ssh-ed25519` (`signatureAlgorithms`,
`sdk/go/client/ssh/algorithm.go:46-54`). `ssh-rsa` signs over SHA-1, so it is
refused when the FIPS 140-3 module is enabled and, outside FIPS mode, unless
`crypto.allow_weak_hashes` is true (`CheckSignatureAlgorithm`,
`sdk/go/client/ssh/algorithm.go:59-75`). A set algorithm is never replaced
by the default: a request the key or its backend cannot honour fails instead
(`SignWithAlgorithm`, `sdk/go/client/ssh/algorithm.go:81-117`).

#### Recognising an algorithm refusal

In Go, a refused algorithm is the typed
`*ssh.UnsupportedSignatureAlgorithmError` (`sdk/go/client/ssh/errors.go:50-69`),
on every transport; test for it with `errors.As`. Its `Algorithm` and
`KeyType` fields name the request and the key; a remote caller (REST, gRPC,
MCP) reads those two fields and nothing more. `Unwrap` returns the backend's
own refusal (for example `backend.ErrInvalidAlgorithm`) only in process, with
the embedded or local client: the backend cause does not cross the wire, so
a remote caller cannot match it with `errors.Is`. Its message is
`sdk/ssh: signature algorithm <algorithm> is not usable with a <key type> key`.

On the wire:

- **REST**: HTTP `400` with the SSH error envelope carrying
  `"code": "unsupported_signature_algorithm"` and the `algorithm` and
  `key_type` fields (`pkg/api/rest/handlers_ssh.go:560-573` and `608-613`;
  the code is `sshwire.UnsupportedSignatureAlgorithmCode`,
  `internal/sshwire/sshwire.go:25`):

  ```jsonc
  {"error": "sdk/ssh: signature algorithm rsa-sha2-256 is not usable with a ssh-ed25519 key",
   "code": "unsupported_signature_algorithm",
   "algorithm": "rsa-sha2-256", "key_type": "ssh-ed25519"}
  ```

  The SDK REST client rebuilds the typed error from `code` alone
  (`sdk/go/client/ssh/rest.go:196-198`).
- **gRPC**: an invalid-argument status with the refusal text above and a
  `google.rpc.ErrorInfo` detail: reason `unsupported_signature_algorithm`,
  domain `xkms.ssh`, metadata `algorithm` and `key_type`
  (`sshStatus`, `pkg/api/grpc/service_ssh.go:366-385`;
  `internal/sshwire/sshwire.go`). The SDK rebuilds the typed error from that
  detail when its algorithm is the one it asked for, with the key type the
  server reports (`grpcSignRefusal`, `sdk/go/client/ssh/algorithm_wire.go:18-28`).
- **MCP**: the error envelope carries only a code and a message, so the
  refusal is an invalid-argument error whose whole message is the refusal
  text above. The SDK reads the key type from that message when the
  algorithm is the one it asked for (`mcpSignRefusal`,
  `sdk/go/client/ssh/algorithm_wire.go:36-52`).

  Any other invalid-argument reply stays an `*ssh.InvalidRequestError`.

### `Pin` (known-hosts)

```jsonc
{"scope": "user", "owner": "alice", "host": "git.example.com",
 "fingerprint": "SHA256:...", "algorithm": "ssh-ed25519",
 "added_at": "2026-09-24T00:00:00Z", "source": "xkmsctl",
 "public_key": "ssh-ed25519 AAAA..."}
```

`public_key` is "required on every pin created via `AddKnownHostRequest` —
the known_hosts store no longer accepts or trusts a fingerprint-only pin"
(`sdk/go/client/ssh/types.go:88-91`).

### `AuthorizedEntry`

```jsonc
{"scope": "user", "owner": "alice", "name": "ci-runner",
 "line": "ssh-ed25519 AAAA... ci-runner",
 "options": ["no-pty"], "comment": ""}
```

## gRPC (`pkg/api/grpc/service_ssh.go`, `pkg/api/grpc/proto/xkmsv1/xkms.proto`)

13 RPCs on `KeystoreService`: `SSHGenerateKey`, `SSHImportKey`,
`SSHListKeys`, `SSHGetKey`, `SSHDeleteKey`, `SSHExportPublic`, `SSHSign`,
`SSHAddKnownHost`, `SSHListKnownHosts`, `SSHRemoveKnownHost`,
`SSHAddAuthorizedKey`, `SSHListAuthorizedKeys`, `SSHRemoveAuthorizedKey`.

**No RPC exists for known-hosts `verify` or authorized-keys `emit`/`verify`.**
The gRPC SDK client fills these client-side by calling `List` and comparing
locally — see [`architecture.md`](architecture.md) §"Backend-selection
surface gap". A caller talking gRPC directly (not through `sdk/go/client/ssh`)
must implement the same List-and-compare pattern itself; there is no
server-side verify/emit call to make.

There is no authorized-key Get RPC either: the gRPC SDK client lists and
matches the name itself. A by-name authorized-key request needs an explicit
owner, because an owner-less list spans every owner the caller may see: the
client refuses an owner-less `AuthorizedKeys().Get` with
`*InvalidRequestError` before any RPC (`sdk/go/client/ssh/grpc.go`), and the
server refuses an owner-less `SSHRemoveAuthorizedKey` with
`InvalidArgument` (`pkg/api/grpc/service_ssh.go`). An owner-less
`SSHListAuthorizedKeys` stays valid.

## MCP (`pkg/api/mcp/handlers_ssh.go`, dispatch table in `server.go:590-608`)

Map-dispatched dotted methods, three families:

- `ssh.keys.generate`, `ssh.keys.import`, `ssh.keys.list`, `ssh.keys.get`,
  `ssh.keys.delete`, `ssh.keys.export`, `ssh.keys.sign`
- `ssh.knownHosts.add`, `ssh.knownHosts.list`, `ssh.knownHosts.remove`,
  `ssh.knownHosts.verify`
- `ssh.authorizedKeys.add`, `ssh.authorizedKeys.get`,
  `ssh.authorizedKeys.list`, `ssh.authorizedKeys.remove`,
  `ssh.authorizedKeys.emit`, `ssh.authorizedKeys.verify`

MCP has dedicated handlers for `knownHosts.verify` and
`authorizedKeys.emit`/`verify` — unlike gRPC, these are real server-side
calls (`pkg/api/mcp/handlers_ssh.go:286,379,397`), not client-side
List-and-compare.

`ssh.keys.sign` acquires a `crypto.Signer` for the named key and signs the
caller-supplied data server-side; there is no separate "get signer" MCP
method — signing is one call.

`Session.Dial` (non-interactive outbound command execution) is **not**
exposed over MCP — see [`../ssh-agent-sessions/`](../ssh-agent-sessions/) and
`pkg/api/mcp/handlers_ssh.go:23` ("Session.Dial is not supported over the MCP
transport"). It is out of this folder's scope regardless.

## Go SDK (embedded, no network)

Any Go program can use `pkg/ssh/keys`, `pkg/ssh/known_hosts`,
`pkg/ssh/authorized` directly, or obtain an `sdkssh.Client` via
`sdkssh.NewEmbedded(EmbeddedOptions{Stores: stores, BackendProvider:
provider})`, where `stores, err := sdkssh.NewStores(daos)` and `daos` is a
go-qrdb `*qrdbsdk.DAOFactory` serving the `ssh` database, without a running
`xkmsd` at all. A `Stores` missing any of its three stores is refused with
`*NilInputError` naming it (`Stores.Keys`, ...). The embedded client trusts its caller: it applies no owner
binding. A multi-tenant server wraps the DAO factory and backends in
`tenancy.New(tenancy.Options{DAOs, Resolver, Permissions})`
(`pkg/ssh/tenancy/client.go:78-144`), exactly as `ensureSSHClient` does
inside the daemon (see architecture.md).

Two functions in `sdk/go/client/ssh` serve a client that talks to a server:

- `NewClientForServerContext(ctx, server, opts)` is `NewClientForServerWith`
  with the network setup it performs (the MCP session initialisation and
  health probe) bound by `ctx` (`sdk/go/client/ssh/dial.go`).
- `ResolveHostKeyOwner(keyScope, keyOwner, hostScope, hostOwner)` returns the
  pin store (scope, owner) a session dial reads host keys from: an omitted
  host scope is the key's, an explicit host-key owner wins, otherwise the key
  owner is reused; with both owners omitted, user-scope pins resolve to the
  caller and any other pin scope is refused
  (`sdk/go/client/ssh/session_dial.go`).

### Migrating the pre-DAO stores

`sdkssh.MigrateLegacyStores(ctx, legacy, daos) (MigrateReport, error)`
(`sdk/go/client/ssh/stores.go:92`) moves the records the pre-DAO stores kept
in a sealed-KV `storage.Backend` into the DAO catalogs, for keys,
known_hosts and authorized_keys here and for sessions and profiles (see
`../ssh-sessions/api.md`). The consumer calls it at store open, with the
backend the old stores used and before `NewStores` serves requests. `legacy`
must be the unpartitioned backend: a `*storage.PrefixBackend` is refused with
`sdkssh.ErrMigratePartitionedSource` before anything moves.
`MigrateReport` counts `Migrated`, `Skipped` and `Failed` records. The call
is idempotent: once everything has moved, a second call migrates nothing. A
record that fails stays in the old backend and comes back as a
`*MigrateRecordError` (`Path`, `Op`, `Err`) inside a
`*MigrateRecordsFailedError`, beside the counts; the next call retries it.
