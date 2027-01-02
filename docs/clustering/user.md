# Clustering — User Guide

> **Status: NORMATIVE** · Feature: `clustering` · Repo: `go-xkms` · Last verified: 2026-12-27

## What clustering gets you

Multiple `xkmsd` nodes sharing one replicated datastore: keys, users, CA
serials, and everything else survive the loss of any single node, and reads
succeed against any member. It is entirely optional — a single node works
identically, just without redundancy.

## Before you start: you need a different binary

Clustering is **not** in the default build. If you `make build` (or run a
pre-built `xkmsd`), setting `cluster.enabled: true` fails immediately:

```
embeddednode: clustering requires building with -tags raft
```

Build it yourself:

```bash
go build -tags raft -o xkmsd ./cmd/xkmsd
```

A `raft`-tagged binary still runs single-node by default — the tag only adds
the capability, it does not turn clustering on.

## Bootstrapping a 3-node cluster

Exactly one node bootstraps (`join: false`, with the complete peer list);
the rest join (`join: true`) after it is healthy.

### Via YAML

Node 1 (bootstrapper):

```yaml
datastore:
  mode: standalone   # this process hosts the qrdb node (the default)
  engine: pebble     # the default
  path: /var/lib/xkms/data

cluster:
  enabled: true
  node_id: 1
  shard_id: 1
  raft_address: "10.0.0.1:63001"
  listen_address: "10.0.0.1:63001"
  peers: "1=10.0.0.1:63001,2=10.0.0.2:63001,3=10.0.0.3:63001"
  # Required on every multi-node replica: go-quicraft admits a Raft member by
  # its identity and nothing else. "spki:" + hex SHA-256 of each OTHER
  # member's Raft certificate SubjectPublicKeyInfo (this node's own entry is
  # derived from its certificate). A bootstrapping node names every initial
  # member; a joining node at least one existing member.
  member_identities: "2=spki:936038a9…,3=spki:c01d77e2…"
  join: false  # First node bootstraps
```

Compute an identity from a member's Raft certificate with
`qrdbd node-identity` (given the certificate file), or with OpenSSL:

```bash
openssl x509 -in node2.crt -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum
```

Nodes 2 and 3 use identical YAML except:

```yaml
cluster:
  node_id: 2  # or 3 for node3
  raft_address: "10.0.0.2:63001"  # or 10.0.0.3:63001
  listen_address: "10.0.0.2:63001"
  member_identities: "1=spki:…"  # at least one existing member
  join: true
```

Clients are redirected to the host part of a node's `raft_address`, with the
API's own port. Use an address there that clients can reach too.

`datastore.path` must be a separate, node-local directory on every node —
never shared or NFS-mounted.

### Via environment variables

Each `XKMS_CLUSTER_*` variable below is an instance of the generic
`XKMS_<SECTION>_<KEY>` environment binding (`pkg/config/load.go:259-266`,
`SetEnvPrefix("XKMS")` + `AutomaticEnv`) applied to `ClusterConfig`'s
`cluster.*` keys (`pkg/config/config.go:804-862`) — `XKMS_CLUSTER_ENABLED`
reads `cluster.enabled`, `XKMS_CLUSTER_NODE_ID` reads `cluster.node_id`, and
so on. Environment variables take precedence over the config file; see
[`../xkmsd-configuration/architecture.md`](../xkmsd-configuration/architecture.md)
for the full precedence order.

Node 1 (bootstrapper):

```bash
export XKMS_CLUSTER_ENABLED=true
export XKMS_CLUSTER_NODE_ID=1
export XKMS_CLUSTER_SHARD_ID=1
export XKMS_CLUSTER_RAFT_ADDRESS=node1:63001
export XKMS_CLUSTER_LISTEN_ADDRESS=node1:63001
export XKMS_CLUSTER_PEERS=1=node1:63001,2=node2:63001,3=node3:63001
export XKMS_CLUSTER_MEMBER_IDENTITIES=2=spki:936038a9…,3=spki:c01d77e2…
export XKMS_CLUSTER_JOIN=false
xkmsd
```

Nodes 2 and 3: identical, with their own `NODE_ID`, `RAFT_ADDRESS`,
`LISTEN_ADDRESS`, and `XKMS_CLUSTER_JOIN=true`. The config file itself
(`datastore.mode: standalone` is required) can be shared across all three nodes
unchanged, with only the per-node identity supplied through environment
variables — see `test/integration/cluster/config.node.yaml` and
`docker-compose.yml` in this repository for a complete, working example
(`gen-certs.sh` there derives `XKMS_CLUSTER_MEMBER_IDENTITIES` from the
per-node Raft certificates).

A node with a `passphrase` or `shamir` barrier boots sealed and serves only
its sealed-window listener until an operator initializes (first boot) or
unseals it through `POST /v1/barrier/initialize` / `POST /v1/barrier/unseal`
— every node, after every restart. The window binds loopback unless
`barrier.sealed_window_allow_remote: true`; the cluster harness sets that
only because its nodes are reachable solely on a private compose network.

If every node sets `join: true`, they block waiting for a leader that never
appears. If more than one sets `join: false`, the cluster may not form
correctly. Bring the bootstrapper up first, confirm it is healthy, then
bring up the joiners.

Every member serves every named database: the CA's records, the trust roots,
the key versions and the rest are replicated, whatever `datastore.engine`
says. A member opens them only once the cluster has a leader. It waits up to 30
seconds for one and then stops, reporting "no leader elected for shard 1
within 30s"; start it again when the other members are up. It then reads the
list of recorded databases, and does not start when one of them is on another
backend, whether or not a feature uses it; the error names each. A running
member's features create databases on Raft only. Do not create one on another
backend by hand on a member: its next start refuses it.

A cluster formed by a build that kept these databases on single members does
not start on this one. Set it up again: see
[Datastore troubleshooting](../datastore/user.md#troubleshooting).

## Securing the Raft channel

Raft peer traffic is a separate network channel from the client APIs. By
default the `ca` block's TrustedCA issues each node's Raft mTLS certificate
from a dedicated cluster intermediate. Without ACME this works only on the
bootstrapping node; a joining node needs ACME enrollment (below) or operator
files. If you would
rather supply certificates yourself:

```yaml
cluster:
  raft_tls:
    ca_cert_file: /etc/xkms/raft-ca.pem
    cert_file: /etc/xkms/raft-cert.pem
    key_file: /etc/xkms/raft-key.pem
```

All three paths must be set together, or none — a partial set is a startup
error. Raft between nodes always runs over mTLS; there is no unencrypted
mode.

### Auto-provisioned Raft mTLS (`raft_enrollment`)

Supplying `raft_tls.*` files by hand does not scale past a few nodes. The
`raft_enrollment` block instead provisions inter-node mTLS touch-free: the
first node stands up a cluster CA and every node obtains its own transport
certificate automatically, in the precedence order above (operator files →
ACME-attested → local CA on any key backend; joiners fetch the trust anchor
via Noise NK / SPKI / DANE / Direct bootstrap). This is the same `pkg/trust/clusterca` toolkit
every product in the stack consumes through `sdk/go/clusterca`.

In every mode but operator files, the `ca` block's `TrustedCA` is the
cluster CA: it signs node certificates through its signer, and no CA private
key is written to disk. Without ACME (local-CA mode, any `key_backend`,
`software` by default) the node needs `ca` configured and cannot join an
existing cluster; enable ACME on joiners.

#### ACME-attested cluster enrollment

With `raft_enrollment.acme.enabled: true`, node certificates are issued
through TPM-attested ACME enroll-01 rather than a shared CA key: the first
node pre-stages the CA hierarchy and issues its own transport leaf; joining
nodes fetch the trust anchor via `raft_enrollment.bootstrap`, then prove
their identity with TPM attestation to the existing node's ACME directory.
No shared CA private key is ever distributed.

```yaml
cluster:
  enabled: true
  node_id: 1
  raft_address: 10.0.0.1:63001
  peers: "1=10.0.0.1:63001,2=10.0.0.2:63001,3=10.0.0.3:63001"
  raft_enrollment:
    trust_domain: prod.cluster
    key_backend: tpm2
    acme:
      enabled: true
      directory_url: https://10.0.0.1:8443/acme/directory  # joining nodes only
    cluster_ca_cn: "Cluster Intermediate CA"
    ca_key_protection: ""   # auto: TPM/HSM -> passphrase -> refuse
    advertise_noise_host: 10.0.0.1
    advertise_noise_port: 63006
    bootstrap:
      spki_pin: <hex SHA-256 SPKI pin>
      server_addr: 10.0.0.1:8443
```

A joining node is named a cluster member only if two things hold:

- it passed enroll-01;
- its `raft_address` (host and port) appears in the serving node's
  `cluster.peers`.

Its certificate then carries `spiffe://<trust_domain>/node/<raft_address>`.
So on the node whose ACME directory joiners use, list every node that will
join in `peers`. Give each joiner exactly the `raft_address` that appears
there. A joiner left out of `peers`, or listed with a different port, gets
a certificate with no node URI. It then stops with `ErrSPIFFEMismatch`
instead of joining.

enroll-01 reaches the joiner on the challenge port (`8080` unless
`raft_enrollment.acme.challenge_port` is set) at the host part of its
`raft_address`. That port must be reachable from the serving node during the
join.

Two admission models are available via the ACME challenge configuration:
**enroll-01** (TPM-attested self-enrollment, touch-free) and **endorse-01**
(EAB-admin-gated: an operator explicitly authorizes each node). See
[Cluster CA key custody](ca-key-custody.md) for the cluster CA key
protection and custody-strategy options (`ca_key_protection`,
`ca_key_strategy`).

## Checking on the cluster

```bash
xkmsctl cluster status
xkmsctl cluster members
```

`status` shows the shard's current leader; `members` lists every replica
with its advertised API endpoints. Run these against any node — they answer
the same regardless of which node you ask.

The embedded web console's dashboard shows only whether the node is
clustered. Status, membership and membership changes are go-qrdb's control
plane and are reached through `xkmsctl cluster` alone.

## Monitoring and debugging

When clustering is enabled, xkms logs cluster startup and election events:

```
time=2026-06-08T10:15:30Z level=info msg="Hosting clustered qrdb engine via NewClusteredNode" node_id=1 shard_id=1 raft_address=node1:63001 members=3 join=false
```

Look for "raft" in logs to see leader elections, membership changes, and
replication status. A healthy cluster responds to read operations on all
members and write operations on the leader.

## Adding and removing nodes

```bash
xkmsctl cluster add --replica-id 4 --raft-address node4:63001 --identity spki:<sha256-hex>
xkmsctl cluster remove --replica-id 4
```

`--identity` is the new node's Raft identity, computed as shown under
"Via YAML". A node the cluster does not know yet needs it.

`remove` does not stop the process on that node — shut it down yourself
afterward, or it will keep trying to participate in a group it is no longer
a member of.

## Rebalancing

If shard load becomes uneven across nodes:

```bash
xkmsctl rebalance report                     # see the imbalance
xkmsctl rebalance plan --dry-run             # preview a move plan
xkmsctl rebalance plan --out plan.json       # save one
xkmsctl rebalance execute --plan plan.json   # run it later, verbatim
```

## What happens if you write to the wrong node

It depends on the transport.

- **gRPC and REST:** the `xkmsctl`/SDK client, and the Go SDK's SSH and login
  clients, are redirected to the current leader automatically and retry once
  with your own credentials. You see the write succeed, not the redirect.
  While no leader is known, for example during an election, you get the
  not-leader error instead: send the write again.
- **QUIC:** you get the not-leader error without an API address, because the
  cluster does not know whether the leader serves HTTP/3. Send the write to
  the leader yourself, or use REST or gRPC.
- **Unix socket:** the client never follows a redirect.

Some requests carry a value that works only once, such as a passkey answer or
an import token. When a follower has already used up that value and cannot
finish the request, REST and QUIC do not send you to the leader: the same
request would fail there. You get a `409` that tells you what to do next: start
again from the first step, sign in, or ask an administrator. A new account whose
passkey was not saved needs an administrator, who deletes it before you can
register again. A refresh token that was used up this way answers `401`: sign in
again.

This is different from a load balancer forwarding your request
server-side: your identity is what reaches the leader, not the follower's.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| "clustering requires building with -tags raft" | you're running a non-`raft` binary | rebuild with `-tags raft` |
| joining nodes hang at startup | the bootstrapper isn't healthy yet, or everyone set `join: true` | confirm the bootstrapper (`join: false`) is up first |
| "no leader elected for shard ... within 30s" | too few members were up to elect a leader | bring the other members up, then start this one again |
| "database ... is recorded on backend ..., which one member alone serves" | the cluster was formed by an earlier build | set the cluster up again on empty data directories |
| "cluster.peers must include this node's own node_id" | the bootstrapper's own `node_id=address` is missing from `peers` | add it |
| a not-leader error you see directly (not auto-retried) | you're on the Unix socket or QUIC transport, or the node could not name the leader's API address, for example during an election | send the write again, or send it to the leader yourself (`xkmsctl cluster status` names it) |
| `409` "the request used up its one-time input and was not completed" | a follower used up a one-time value, then could not write | start again from the first step, with a new challenge or import token; for an import into Cloud KMS, Vault or a PKCS#11 token, first look there for the key and remove it |
| `409` "the passkey was not saved, start again from the first step with the same invitation" | a follower could not save the passkey of an invitation | open the invitation again |
| `409` "the passkey was not saved" | a follower could not save the passkey of a registration | signed in: add the passkey again; registering: an administrator deletes the new account, then register again |
| `409` "the passkey was saved but no token was issued" | the passkey works, the session was not created | sign in with the new passkey |
| `409` "the passkey was saved but the account was not activated" | an invitation was only half used | an administrator deletes the account and sends a new invitation |
| `409` "the passkey was saved but it is not known whether the account was activated" | the account could not be read after the failure | sign in with the new passkey; if that is refused, an administrator checks the account and does not delete it unseen |
| `409` "the account was already activated or disabled and the new passkey could not be removed" | another request changed the account first | an administrator checks the passkeys of the account |
| `409` "the account is active, sign in" | the invitation did its work, but was not marked as redeemed | sign in |
| `cluster add`/`remove` fails with a conflict | you ran it against a standalone (non-clustered) node | there's no Raft group to modify on a standalone node |
| raft_tls partially set, server won't start | all three of `ca_cert_file`/`cert_file`/`key_file` must be set together | set all three, or remove all three and let the TrustedCA issue them |

## Where to go next

- [Datastore](../datastore/user.md) — the `datastore:` block
  clustering builds on
- [RBAC](../rbac/user.md) — who may do what
- [Certificate authority](../certificate-authority/user.md) — the runtime
  CA that ACME-attested cluster enrollment builds on
