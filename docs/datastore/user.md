# Datastore — User Guide

> **Status: NORMATIVE** · Feature: `datastore` · Repo: `go-xkms` · Last verified: 2026-10-07

## What this is

Every persistent thing `xkmsd` owns — keys, users, certificates, audit
records — is written through one global datastore, chosen once when the
server is configured. This page is for the operator making that choice; it
is not something an end user or API caller interacts with directly.

Unlike older releases, there is no way to configure a subsystem to skip the
datastore: `xkmsd` always stores through it, so encryption-at-rest (the
barrier), RBAC's identity plane, and (when enabled) Raft replication apply
uniformly to everything the server persists — nothing is written to disk in
the clear or outside the barrier by default.

## Choosing the local engine

Set `datastore.engine` in `xkmsd.yaml` (or `XKMS_DATASTORE_ENGINE`):

| Value | What it is | When to use it |
|---|---|---|
| `pebble` (default) | An embedded LSM-tree database in one directory | Production, single node. This is what you get if you set nothing. |
| `file` | One plain file per key, human-inspectable | Development, or when you want to look at what is stored without a tool |
| `memory` | Nothing survives a restart | Tests only |

```yaml
datastore:
  engine: "pebble"
  path: "/var/lib/xkms/data"
```

A `"standalone"` server with `datastore.path` unset will not start, whatever
the engine (`memory` included: go-qrdb keeps node state there) — there is
no built-in default directory. Set it explicitly.

## Choosing standalone vs. remote

Set `datastore.mode`:

| Value | What it is | When to use it |
|---|---|---|
| `standalone` (default) | This process hosts the qrdb engine itself | The normal case — a single node, or a Raft cluster member (see [`../clustering/user.md`](../clustering/user.md)) |
| `remote` | This process dials an already-running qrdb cluster | A fleet of `xkmsd` API servers sharing one externally-hosted datastore |

```yaml
datastore:
  mode: "remote"
  remote:
    address: "https://qrdb.example.com:63002"
    transport: "rest"
```

## What a remote datastore rules out

Two settings need `datastore.mode: "standalone"`, because both are built on
the qrdb node this process hosts and a `"remote"` deployment hosts none.
`xkmsd` refuses either one with `"remote"` when it checks its configuration,
before it opens any storage:

- **The API protocols: Unix socket, REST, gRPC, QUIC and MCP.** The embedded
  qrdb node is the unified API server, the local Unix socket included. A
  `"remote"` deployment can enable only the `noise` protocol. See
  [`../clustering/user.md`](../clustering/user.md).
- **A certificate authority (the `ca` section).** The CA issues nothing
  without an entry in its transparency log, and that log is kept on the
  embedded node.

RBAC has no such restriction: it works in either mode, because every
deployment is qrdb-backed now. See [`../rbac/user.md`](../rbac/user.md).

## Opening the datastore from Go (SDK)

An embedder without `xkmsd` opens the same datastore through the SDK. It
gets the go-qrdb client and a DAO factory, and can hand the key backends a
storage view over that factory:

```go
ds, err := xkms.OpenDatastore(ctx, xkms.DatastoreConfig{
	Engine: "pebble",
	Path:   "/var/lib/xkms/data",
}, logger)
if err != nil {
	return err
}
defer ds.Close()

keyStorage, err := xkms.DatastoreStorage(ds.DAOFactory())
if err != nil {
	return err
}
// Pass keyStorage as AutoConfig.Datastore.
```

For a remote cluster, set `Mode: "remote"` and `Remote` (address,
`rest` or `grpc` transport, TLS) instead of `Engine`/`Path`.

## Switching engines or modes

Nothing migrates your data automatically. If you change `datastore.engine`
or `datastore.mode` on a deployment that already has data, the server starts
a **new, empty** store — your existing keys and certificates stay in the
old configuration's files, untouched and unreachable through the new one.
Plan a switch as a fresh deployment (or a manual, out-of-band export/import
if one is needed), never as a config edit on a running system.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| server refuses to start: "datastore.path must be specified for datastore.engine ..." | `datastore.path` is empty | Set `datastore.path` (or `XKMS_DATASTORE_PATH`) |
| server refuses to start: "the unix, rest, grpc, quic and mcp protocols require datastore.mode \"standalone\" ..." | you enabled the Unix socket, REST, gRPC, QUIC or MCP with `datastore.mode: remote` | switch to `standalone`, or disable all five; only `noise` works with a remote datastore |
| server refuses to start: "ca requires datastore.mode \"standalone\" ..." | the configuration has a `ca` section and `datastore.mode: remote` | switch to `standalone`, or remove the `ca` section |
| server refuses to start: "config: unknown datastore.engine ..." / "config: unknown datastore.mode ..." | a typo in `datastore.engine`/`datastore.mode` | use one of `memory`/`file`/`pebble` for engine, `standalone`/`remote` for mode |
| "storage: engine open-pebble: database already open" | two `xkmsd` processes pointed at the same `pebble` path | use separate `path` values, or run one server |
| data from before a `datastore.engine`/`.mode` change is gone | expected — see "Switching engines or modes" above | restore the old configuration, or plan a real migration |
