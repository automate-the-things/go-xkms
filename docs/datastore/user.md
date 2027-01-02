# Datastore — User Guide

> **Status: NORMATIVE** · Feature: `datastore` · Repo: `go-xkms` · Last verified: 2026-12-27

## What this is

Almost everything persistent that `xkmsd` owns — keys, users, certificates,
product audit records — is written through one global datastore, chosen once
when the server is configured. This page is for the operator making that choice; it
is not something an end user or API caller interacts with directly.

No setting makes a subsystem skip the datastore. Encryption at rest (the
barrier), RBAC's identity plane and, when enabled, Raft replication apply to
everything stored in it.

A few files stay outside the datastore: the PIN state in
`<datastore.path>/pin`, the ACME server's own audit log file, and the files
the server needs before the datastore opens. The files themselves
are not replicated. See
[engineering.md](engineering.md#genuinely-pre-datastore-material).

## Choosing the local engine

Set `datastore.engine` in `xkmsd.yaml` (or `XKMS_DATASTORE_ENGINE`):

| Value | What it is | When to use it |
|---|---|---|
| `pebble` (default) | An embedded LSM-tree database in one directory | Production, single node. This is what you get if you set nothing. |
| `file` | One owner-only file per key, named by a hash of the key. The directory must be empty or already initialised by this engine | Development |
| `memory` | Nothing survives a restart | Tests only |

```yaml
datastore:
  engine: "pebble"
  path: "/var/lib/xkms/data"
```

A `"standalone"` server with `datastore.path` unset will not start, whatever
the engine (`memory` included: go-qrdb keeps node state there) — there is
no built-in default directory. Set it explicitly.

On a cluster member (`cluster.enabled: true`) the named databases, such as
`ca` and `trust_roots`, are always on Raft, whatever `datastore.engine` says.
A `datastore.databases` entry may leave its `backend` out or set it to
`raft`; the server refuses any other value.

## Choosing standalone vs. remote

Set `datastore.mode`:

| Value | What it is | When to use it |
|---|---|---|
| `standalone` (default) | This process hosts the qrdb engine itself | Always for `xkmsd` — a single node, or a Raft cluster member (see [`../clustering/user.md`](../clustering/user.md)) |
| `remote` | This process dials an already-running qrdb cluster | Only from Go: a program that embeds the server through `server.New`, or opens the datastore through the SDK. `xkmsd` does not start with it |

`xkmsd` needs `standalone`. It refuses to start, and refuses to reload,
without a `ca` section, and a `ca` section is refused with `remote`, so no
`xkmsd` configuration passes both checks. To run several `xkmsd` servers over
the same data, make them members of one Raft cluster.

A program that embeds the server sets the same keys in its configuration:

```yaml
datastore:
  mode: "remote"
  remote:
    address: "https://qrdb.example.com:63002"
    transport: "rest"
```

## What a remote datastore rules out

Five settings need `datastore.mode: "standalone"`, because all are built on
the qrdb node this process hosts and a `"remote"` deployment hosts none.
Validation refuses each one with `"remote"`, before any storage is opened:

- **The API protocols: Unix socket, REST, gRPC, QUIC and MCP.** The embedded
  qrdb node is the unified API server, the local Unix socket included. A
  `"remote"` deployment can enable only the `noise` protocol. See
  [`../clustering/user.md`](../clustering/user.md).
- **A certificate authority (the `ca` section).** The CA issues nothing
  without an entry in its transparency log, and that log is kept on the
  embedded node. `xkmsd` requires a CA, so it cannot use `"remote"` at all.
  `server.New` does not require one: a program that embeds the server can
  leave `ca` unset and run without a CA.
- **Clustering (`cluster.enabled`).** The Raft member is the embedded node.
- **The attested-caller gate (`attestation.peer_gate`, any mode but off).** It
  is installed on the embedded node.
- **`credentials.seal_strategy: barrier`.** It needs the embedded node's
  barrier, so `barrier.enabled` must be true as well.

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
| server refuses to start: "datastore.path must be specified for datastore.mode ..." | `datastore.path` is empty | Set `datastore.path` (or `XKMS_DATASTORE_PATH`) |
| server refuses to start: "the unix, rest, grpc, quic and mcp protocols require datastore.mode \"standalone\" ..." | you enabled the Unix socket, REST, gRPC, QUIC or MCP with `datastore.mode: remote` | for `xkmsd`, set `datastore.mode: standalone`; a program that embeds the server can instead disable all five, since only `noise` works with a remote datastore |
| server refuses to start: "ca requires datastore.mode \"standalone\" ..." | the configuration has a `ca` section and `datastore.mode: remote` | for `xkmsd`, set `datastore.mode: standalone` and keep the `ca` section, which it requires; a program that embeds the server can instead leave `ca` unset |
| `xkmsd` refuses to start with an insecure configuration, and the gaps list "no CA configured (ca is unset) ..." | the configuration has no `ca` section | add the `ca` section, with `datastore.mode: standalone` |
| server refuses to start: "config: unknown datastore.engine ..." / "config: unknown datastore.mode ..." | a typo in `datastore.engine`/`datastore.mode` | use one of `memory`/`file`/`pebble` for engine, `standalone`/`remote` for mode |
| server refuses to start: "config: datastore.databases[...].backend is ..., but with cluster.enabled every database is on "raft" ..." | an entry places a database on one member of the cluster | remove the entry's `backend`, or set it to `raft` |
| server refuses to start: "datastore: database ... is recorded on backend ..., which one member alone serves ..." | the cluster was formed by an earlier build, or someone created a database on one member's own backend | set the cluster up again on empty data directories; nothing migrates the data |
| the server does not start because the `pebble` directory is locked | two `xkmsd` processes pointed at the same `pebble` path | use separate `path` values, or run one server |
| data from before a `datastore.engine`/`.mode` change is gone | expected — see "Switching engines or modes" above | restore the old configuration, or plan a real migration |
