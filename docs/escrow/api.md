# Key Escrow — API

> **Status: NORMATIVE** · Feature: `escrow` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

## Capability matrix

| Capability | REST / gRPC / Unix / QUIC / MCP / USB | Embedded (`EscrowService.`) | Permission |
|---|---|---|---|
| Escrow a key | not implemented | `EscrowKey` | **unresolved — see below** |
| Recover a key | not implemented | `RecoverKey` | **unresolved — see below** |
| List escrowed keys | not implemented | `ListEscrowed` | **unresolved — see below** |
| Revoke an escrowed key | not implemented | `RevokeEscrow` | **unresolved — see below** |

`transport.EscrowService` (`pkg/api/transport/client.go`) and
`transport.EscrowServicer` (`pkg/api/transport/servicer.go`) are not embedded
in `Client` / `XKMSServicer`. Escrow's RBAC model is unresolved — see below —
and nothing about REST, gRPC, QUIC, Unix, MCP or USB routes to escrow: none
of the six transports implements the four methods.

`embedded.XKMSServicer` (`pkg/api/transport/embedded/servicer.go`) is now the
one place in the stack that still composes `EscrowServicer` into the wider
servicer surface it requires from its backing service, and
`*embedded.Transport` is the one concrete type satisfying
`transport.EscrowService` (`pkg/api/transport/embedded/transport.go` delegates
each method straight to the injected service). A caller holding a generic
`transport.Client` that needs escrow type-asserts it to `transport.EscrowService`
and handles the "not this transport" case; there is no route to reach it
through the umbrella interfaces.

## Embedded Go SDK works today

Any Go program that embeds `pkg/xkms.XKMSService` directly, or obtains a
`sdk/go` `Client` via `xkms.NewEmbedded(service)` /
`xkms.New(&BackendConfig{Protocol: xkms.ProtocolEmbedded, Service: service})`,
can call escrow today with no additional wiring:

```go
receipts, err := client.EscrowKey(ctx, &transport.EscrowRequest{
	KeyID:             "backup-root-key",
	WrappedKey:        wrappedKeyBytes, // already wrapped with AES-KW or RSA-OAEP
	WrappingAlgorithm: "AES-KW",
	Purpose:           "backup",
})

resp, err := client.RecoverKey(ctx, &transport.RecoverRequest{KeyID: "backup-root-key"})

records, err := client.ListEscrowed(ctx)

err = client.RevokeEscrow(ctx, receipts[0].EscrowID)
```

When only some agents fail, `EscrowKey` and `ListEscrowed` return the receipts
or records of the others together with a non-nil error, which `errors.Is` can
inspect for each agent that failed. Keep the result before handling the error.

`transport.EscrowRequest`, `EscrowReceipt`, `RecoverRequest`,
`RecoverResponse`, and `EscrowRecord` are aliases of the `pkg/escrow` domain
types (`pkg/api/transport/types_escrow.go`), re-exported again under
`sdk/go` (`xkms.EscrowRequest`, …) and `sdk/go/transport`
(`transport.EscrowRequest`, …) for external consumers.

The embedded transport carries **no permission check** — it is a same-process
call into whichever `*xkms.XKMSService` the embedding program constructed,
which is also true of every other embedded-only capability (for
example `SealStore*`). This is why embedded reachability does not require
resolving the open question below: the embedding process is already the
trust boundary.

## Why no network transport implements it

Every existing key-material REST route in `pkg/api/rest/routes.go` is gated by
an RBAC `resource:action` permission: one of go-qrdb's canonical registry
(`go-qrdb/pkg/permission/constants.go`), or one of the few xkms declares itself
in `pkg/auth/permissions.go`. go-qrdb's registry has no `escrow`
resource as of `v0.16.3-alpha`, so there is no RBAC pair to gate a route with
— and adding one unilaterally, or silently reusing an existing one (the
closest candidates are `keys:export` for escrowing and `keys:import` for
recovery), is a security-policy decision this change does not make on its
own. See [`architecture.md`](architecture.md#what-is-not-wired-yet-and-why)
for the full reasoning and the concrete paths to resolve it.

Once resolved, wiring a transport back in is mechanical: add the four `EscrowKey`/`RecoverKey`/`ListEscrowed`/`RevokeEscrow`
methods to that transport's `Transport` type (delegating to the wire call,
exactly as every other implemented capability does), four `perm(...)` entries
to `pkg/api/rest/routes.go` calling `s.escrowHandlers.*Handler` (a new
`EscrowHandlers` type following `pkg/api/rest/handlers_credentials.go`), and the
equivalent gRPC/QUIC/Unix/MCP dispatch entries — the servicer, request/response
types, and error handling underneath are already in place and tested. Adding
those four methods back to a transport is also what makes it implement
`transport.EscrowService` again (go-xkms#692); until then it deliberately does
not.
