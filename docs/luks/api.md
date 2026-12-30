# LUKS (root module) — API

> **Status: NORMATIVE** · Feature: `luks` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

**No REST, gRPC, QUIC, Unix, or MCP surface.** No route,
RPC or tool under `pkg/api` or `pkg/server` creates, unlocks or mounts a
volume. The only LUKS names there are in algorithm discovery, whose response
lists the LUKS2 ciphers, key sizes, KDFs and integrity modes
(`pkg/types/algorithm_discovery.go`).

This tracks the finding in [`architecture.md`](architecture.md#consumers):
`pkg/luks` has exactly one in-tree importer outside its tests, `sdk/go/luks`, which is a
type-and-value alias re-export with no service layer, no RPC definitions,
and no route registration of its own. There is nothing behind an API surface
to expose — a route would have no server-side implementation to call.

The only network-reachable path today is embedding `pkg/luks` (through its
`sdk/go/luks` re-export) directly into a Go binary and calling `Manager` /
`TPMSealer` in-process — exactly what `xkey` does, as of go-xkms#917, for
its `xkey luks2 *` commands (documented at
[`go-xkey/docs/luks/api.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/luks/api.md), which likewise
has no server-transport surface — it operates entirely through the local
`xkey` CLI and GUI processes).
