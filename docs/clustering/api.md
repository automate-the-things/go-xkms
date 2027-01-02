# Clustering — API

> **Status: NORMATIVE** · Feature: `clustering` · Repo: `go-xkms` · Last verified: 2026-12-27

Clustering shows up on xkms's own API surface (REST, gRPC, QUIC, MCP — the
transports documented in
[`../key-management/api.md`](../key-management/api.md)) in one way only: a
not-leader redirect that applies to every write endpoint on every transport.

xkms carries no cluster status, membership or membership-mutation endpoint of
its own on any transport. Those belong to go-qrdb's control plane: its
`AdminService`, which the embedded node itself serves on its TLS Unix socket
behind its authentication chain (go-qrdb `pkg/server/server.go`, enabled by
`pkg/server/qrdb_node.go:85-108`), and the node's admin-plane `GET /peers`. `xkmsctl cluster` and `rebalance` (cli.md)
speak that control plane directly. The former `GET /api/v1/cluster/status` and
`GET /api/v1/cluster/members` REST routes re-hosted it and were removed.

## SDK: the cluster node URI hook

An embedder that serves the cluster CA's ACME directory registers the same
pre-sign hook `xkmsd` registers:

```go
hooks := handlers.NewOrderPreSignHookRegistry()
hooks.Register(acmesdk.NewACMEClusterNodeURISANHook(trustDomain, members))
```

`members` maps replica ID to Raft `host:port` and must cover every joiner.
The hook stamps `spiffe://<trustDomain>/node/<host:port>` onto a TCG-CSR-IDEVID
order whose only validated challenge is `enroll-01` and whose one identifier is
a `permanent-identifier` that is a member address. It adds nothing to any other
order, nor to an order with more than one identifier or authorization
(`sdk/go/acme/acme_server.go`, `pkg/acme/server/handlers/hooks_urisan.go`).
The hook appends the URI to `OrderPreSignHookContext.URIs` and returns no
extension. A hook of your own that adds a URI name does the same: the CA
encodes the certificate's one `subjectAltName` extension. Finalization fails,
and nothing is signed, when a granted URI is nil, not absolute or not an
IA5String, or when any hook returns a `subjectAltName` extension beside a
granted URI.

`NewACMEClusterNodeURISANHook` replaces
`NewACMEPermanentIdentifierURISANHook`, which stamped any identifier.

## `/auth/me` capability flag

`GET /api/v1/auth/me` (`pkg/api/rest/handlers_auth.go:capabilityFlags`)
reports `"cluster": true` only when `XKMSService.Clustered()` is true — i.e.
only on an actually-clustered node. The web console's dashboard renders this
flag as its "clustered" / "standalone" card; it makes no cluster API call.

## Not-leader redirect, per transport

Applies to every clustered *write* endpoint (`POST /api/v1/keys`, `POST
/api/v1/ca/sign-csr`, …).

| Transport | Mechanism |
|---|---|
| REST | HTTP `421 Misdirected Request`. Headers `X-XKMS-Shard-ID`, `X-XKMS-Leader-ID`, `X-XKMS-Leader-Address`, `X-XKMS-Leader-API-Address` (`X-XKMS-Shard-ID` is always sent; each leader header is omitted, never emitted empty, when unresolved). JSON body: `{"error": "...", "shard_id": N, "leader_id": N, "leader_address": "...", "leader_api_address": "..."}` (`NotLeaderResponse`, `pkg/api/rest/errors.go`); the two addresses are omitted when unknown. Every route resolves the leader API address in one place (`redirectNotLeader`, `pkg/api/rest/leader_redirect.go`). |
| gRPC | `codes.FailedPrecondition` status, with an `ErrorInfo` detail: `Reason: "NOT_LEADER"`, `Domain: "xkms.cluster"`, `Metadata: {shard_id, leader_id, leader_address, leader_api_address?}` (`pkg/api/grpc/errors.go:notLeaderStatus`). |
| QUIC | Same `421` mapping as REST, always without `leader_api_address` and its header — QUIC is HTTP/3 served on the unified REST listener, not a separate server package. |
| MCP | No dedicated translation — verified absent: `pkg/api/mcp` calls neither `AsNotLeader` nor constructs an `ErrNotLeader`-aware response. A write against a follower reaches the same servicer-level `xkms.ErrNotLeader`, but MCP surfaces it through its generic error path (the error's plain text), without the structured shard/leader metadata REST and gRPC attach. |

`leader_address` is the leader's **Raft peer** address — not dialable as an
API endpoint. `leader_api_address` is the address to dial to reach the
leader over the **same** API protocol the failed request used, resolved via
`XKMSService.ClusterLeaderEndpoint(ctx, protocol)`
(`pkg/xkms/servicer_cluster.go`); it is empty (and omitted) when the leader
has advertised nothing for that protocol. Every gRPC RPC and every REST
route resolves it. A QUIC caller is never given one: a member serves HTTP/3 on
its REST port only when `rest.http3` is on, and the cluster registry does not
hold that setting. The follower looks the address up as its own
service principal, so the answer does not depend on the caller's rights.

## Redirect behavior

- The SDK client follows a not-leader response that carries
  `leader_api_address`. Without that address it returns the not-leader error
  to the caller, who must send the write to the leader. This is the case when
  the follower cannot resolve the address, for example during an election, and
  always over QUIC.
- The Go SDK's SSH client (`sdk/go/client/ssh`) and login client
  (`xkms.LoginClient`) follow the REST redirect in the same way. These two and
  the SDK client over REST take the leader's address from an answer of the
  configured server only, not from a host that an HTTP redirect led to.
- A REST or QUIC request that used up a one-time input before the follower's
  write was refused is not redirected, because the leader would refuse the
  same input. It answers `409 Conflict` without leader headers, and the message
  names the step that is left:

  | Request | What was done | Step that is left |
  |---|---|---|
  | passkey registration (SDK and browser routes) | passkey not saved | add the passkey again when signed in; a new account must be deleted by an administrator before its address can register again |
  | passkey registration (SDK and browser routes) | passkey saved, no token issued | sign in with the new passkey |
  | invitation, passkey | passkey not saved | start again with the same invitation |
  | invitation, passkey | passkey saved, account confirmed as not activated | an administrator deletes the account and sends a new invitation |
  | invitation, passkey | passkey saved, state of the account not known | sign in with the new passkey; if that is refused, an administrator checks the account |
  | invitation, passkey | account activated or disabled by another request, new passkey not removed | an administrator checks the passkeys of the account |
  | invitation, passkey or PIV | account active, invitation not marked as redeemed | sign in |
  | peer attestation | challenge used up | start again from the first step |
  | key import or unwrap | import token used up | start again from the first step |
  | key import (Cloud KMS, Vault, PKCS#11) | key created in the external store, its record not saved | remove the key or key version from that store, then start again from the first step |
  | OIDC credential | authorization code or refresh token used up at the provider | log in again |

  An import that left its token usable and no key in the external store answers
  `421` as any other write. The `409` for an import has the same message in both
  cases of the table. A used-up refresh token answers `401`: the caller signs in again.
- The SDK client follows a not-leader response **once**; a second one is
  returned to the caller unchanged rather than chased, so a leadership flap
  cannot cause a redirect loop.
- The retry reuses the caller's own TLS configuration and credentials — only
  the scheme and host change. Path, query, headers, and body are preserved.
  This is why the redirect is safe: the caller re-presents its **own**
  identity to the leader, which runs the identical authenticate-then-authorize
  path it runs for a directly-dialed request.
- The client's configured target address is never permanently repointed; a
  transient leadership change does not stick.
- The **Unix socket** transport does not follow redirects — a local socket
  client has no network credentials to re-present to a remote leader, so it
  surfaces the typed not-leader error instead of hanging.

## Advertised endpoints

Each node publishes its own client-facing API endpoints (keyed by protocol:
`rest`, `grpc`, `mcp` — a protocol absent from the map means that
node does not serve it) into the cluster registry, derived from
the host part of `cluster.raft_address` plus each enabled protocol's
configured port. The Raft port is never used. A wildcard host advertises
nothing. The Unix socket is
never advertised (a socket path is only meaningful on the node that owns
it). `xkmsctl cluster members` shows these endpoints per replica.

## Reads vs. writes

Read operations succeed on any member (served with follower-read
consistency — see
[`../datastore/engineering.md`](../datastore/engineering.md)).
Only writes require the leader and trigger the redirect above.
