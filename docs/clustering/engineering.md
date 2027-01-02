# Clustering — Engineering Contract

> **Status: NORMATIVE** · Feature: `clustering` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface

### Config — `pkg/config/config.go:ClusterConfig`

```go
type ClusterConfig struct {
	Enabled       bool                 `yaml:"enabled"`
	NodeID        uint64               `yaml:"node_id"`
	ShardID       uint64               `yaml:"shard_id"`
	DeploymentID  uint64               `yaml:"deployment_id"`
	RaftAddress   string               `yaml:"raft_address"`
	ListenAddress string               `yaml:"listen_address"`
	Peers         string               `yaml:"peers"`
	MemberIdentities string            `yaml:"member_identities"`
	Join          bool                 `yaml:"join"`
	RaftTLS       RaftTLSConfig        `yaml:"raft_tls"`
	RaftEnrollment RaftEnrollmentConfig `yaml:"raft_enrollment"`
}

func (c ClusterConfig) Members() (map[uint64]string, error)
```

```go
type RaftTLSConfig struct {
	CACertFile string `yaml:"ca_cert_file"`
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
}
func (r RaftTLSConfig) Enabled() bool
func (r RaftTLSConfig) IsComplete() bool
```

```go
type RaftEnrollmentConfig struct {
	TrustDomain        string                   `yaml:"trust_domain"`         // default "xkms.cluster"
	KeyBackend         string                   `yaml:"key_backend"`          // "" | "tpm2" | "pkcs11"
	AdvertiseNoisePort int                      `yaml:"advertise_noise_port"` // default 63006
	AdvertiseNoiseHost string                   `yaml:"advertise_noise_host"` // defaults to server.host
	Bootstrap          RaftBootstrapConfig      `yaml:"bootstrap"`
	ACME               RaftACMEEnrollmentConfig `yaml:"acme"`
	ClusterCACN        string                   `yaml:"cluster_ca_cn"`
	CAKeyProtection    string                   `yaml:"ca_key_protection"` // "" | "tpm2" | "pkcs11" | "passphrase" | "none"
	CAKeyPassphrase    *types.SecretValue        `yaml:"ca_key_passphrase"`
	CAKeyStrategy      string                   `yaml:"ca_key_strategy"`   // "" | "barrier" | "hsm" | "tpm-kek"
}

type RaftBootstrapConfig struct {
	NoiseKey, NoiseAddr, SPKIPin, ServerAddr, DANEDNS string
	DANEDoT    bool
	DirectURL  string
}
func (b RaftBootstrapConfig) Configured() bool

type RaftACMEEnrollmentConfig struct {
	Enabled       bool   `yaml:"enabled"`
	DirectoryURL  string `yaml:"directory_url"`
	ChallengePort string `yaml:"challenge_port"` // default "8080"
}
```

### `pkg/embeddednode` — the single, build-tag-dispatched node builder

```go
// !raft build (pkg/embeddednode/node_standalone.go)
func NewNode(ctx context.Context, opts *NodeOptions) (*NodeResult, error) // always standalone; ErrClusterRequiresRaftBuild if opts.Cluster.Enabled

// raft build (pkg/embeddednode/node_cluster.go)
func NewNode(ctx context.Context, opts *NodeOptions) (*NodeResult, error) // standalone if !opts.Cluster.Enabled, else qrdbnode.NewClusteredNode
```

A multi-member cluster resolves its Raft mTLS material through
`NodeOptions.RaftMTLSResolver`, which is required: a nil resolver fails with
`ErrNilRaftMTLSResolver` (`pkg/embeddednode/node_errors.go`), because there is
no built-in path that would write a cluster CA key to disk. NewNode passes
the material to go-qrdb with `qrdbnode.WithRaftMTLS`; `NodeResult.Advertiser`
hands that advertiser's lifecycle to the caller, and a build that fails stops
the advertiser itself, also when the resolver returned it with an error.
`pkg/server` stops it with the node, after a failed boot as well as on
`Shutdown`. `OpenEmbeddedNode` layers the
deployment's seal posture and storage config over `NewNode`; it always opens a
standalone node, and appends the caller's `ExtraServerOptions` and
`ExtraNodeOptions` last, so they override the options it derives. The SDK
re-exports the builder as `NewDaemonNode` / `DaemonOptions` /
`DaemonNodeResult` (`sdk/go/daemon.go`).

Both builds append xkms's service principal to the caller's
`NodeOptions.NodeOptions` (a copy; the caller's slice is untouched):
`serviceprincipal.Option()` on a standalone node, audited as
`qrdb-service:xkms`, and `serviceprincipal.ClusteredOption()` on a clustered
one, single-member or not, audited as `qrdb-service:xkms-cluster-member`. A
member's grant is identical on every member, so a call xkms makes on
its own behalf behaves the same whichever member makes it. The grant and
the call sites that run as it are in `docs/datastore/engineering.md`.

### `pkg/server` — the xkmsd-specific composition

```go
func (s *Server) buildXKMSQRDBConfig() *qrdbsdk.DaemonConfig       // qrdb_node.go
func (s *Server) initEmbeddedQRDBNode() error                      // qrdb_node.go
func (s *Server) newQRDBNode(qcfg, serverOpts, nodeOpts) (*qrdbnode.Node, error) // build-tag specific: qrdb_node_standalone.go / qrdb_node_cluster.go
func (s *Server) waitForClusterLeader() error                      // qrdb_node.go
func (s *Server) resolveRaftMTLS(ctx, members) (*qrdbnode.RaftMTLSConfig, *clusterenroll.Advertiser, error) // raft build only, qrdb_node_cluster.go
```

### `pkg/xkms` — leader-endpoint resolution (`pkg/xkms/servicer_cluster.go`)

`XKMSService` wires an optional `cluster ClusterClient` (nil on a standalone
node) plus `clusterShardID`, set once at composition time by
`SetClusterClient(c ClusterClient, shardID uint64)` (`pkg/xkms/service.go`).
`pkg/server/server.go` calls it with a live `*clusterClientAdapter`
(`pkg/server/cluster_adapter.go`, bridging the embedded go-qrdb node's
`*qrdbsdk.ClusterClient`) only when
`s.qrdbClient != nil && s.config.Cluster.Enabled`; otherwise it passes `nil`.

```go
type ClusterClient interface {
    LeaderEndpoint(ctx context.Context, shardID uint64, protocol string) (string, error)
}
```

| Method | Standalone behavior | Clustered behavior |
|---|---|---|
| `Clustered() bool` | `false` | `true` |
| `ClusterLeaderEndpoint(ctx, protocol) (string, error)` | returns `"", nil` | resolves the leader's advertised address for `protocol`; returns `*ClusterLeaderEndpointError` on failure |

xkms has no cluster status, membership or mutation method: those are go-qrdb's
`AdminService`, reached through `xkmsctl cluster` (cli.md). The REST
`/auth/me` `capabilities.cluster` flag reports `Clustered()`
(`pkg/api/rest/handlers_auth.go:capabilityFlags`).

### Not-leader translation — `pkg/xkms/errors.go`

```go
type ErrNotLeader struct {
	ShardID, LeaderID uint64
	LeaderAddress     string // Raft peer address — NOT dialable as an API endpoint
	LeaderAPIAddress  string // dialable address for the SAME protocol the failed request used
}
func AsNotLeader(err error) (*ErrNotLeader, bool)
```

## RBAC vocabulary

xkms defines no cluster permission of its own: it serves no cluster route.
Cluster status, membership and membership changes are authorized by go-qrdb's
control plane (`pkg/permission/constants.go` in go-qrdb: `AdminStatus`,
`AdminPeers`, `AdminAddMember`, `AdminRemoveMember`).

## Invariants

- **Clustering requires the `raft` build tag at compile time**, and
  `datastore.mode: "standalone"` at config time. Neither is optional; the
  non-raft build refuses `cluster.enabled=true` outright
  (`ErrClusterRequiresRaftBuild`), and `Config.Validate` refuses
  `cluster.enabled=true` with any other `datastore.mode`.
- **A raft-tagged binary without `cluster.enabled` still runs standalone.**
  The tag adds capability; it does not change default behavior.
- **Multi-node Raft always requires mTLS.** `resolveRaftMTLS` is consulted
  only when `len(members) > 1`; a single-node "cluster" uses an in-process
  transport.
- **The runtime xkms CA is never the Raft mTLS root.** It is hosted by the
  node the Raft transport replicates — using it would be circular
  (`ClusterConfig.RaftTLS` doc comment).
- **Exactly one redirect hop.** The SDK client follows a not-leader response
  that carries the leader's API address once; a second one is returned to the caller rather than chased, so a
  leadership flap cannot loop. The REST, SSH and login clients check the
  address with the same code (`internal/leaderaddr`), which accepts only a bare
  host and port. The SSH and login clients take it from the configured server
  only.
- **A used-up one-time input is never sent on.** A REST handler that consumed
  one before the write was refused answers `409` through `refuseSpent` or a
  variant of it (`pkg/api/rest/leader_redirect.go`), not with the leader's
  address. The browser registration route (`pkg/webauthn/http/handler.go`) and
  the SDK route take their answers from `internal/passkeyreg`, which tells a
  passkey that was saved from one that was not.
- **The Unix socket transport never follows redirects** — a local socket
  client has no network credentials to re-present to a remote leader, so it
  surfaces the typed not-leader error instead.
- **`waitForClusterLeader` gates readiness only when `Cluster.Enabled`.**
  Standalone nodes never wait on a leader election.

- **Boot-time writes wait out a leader change.** The first-boot and TLS
  server certificate writes go through `retryNotLeader`
  (`pkg/server/leader_retry.go`): a not-leader refusal is retried for up to
  90 s, with a backoff from 250 ms to 2 s.

## Error semantics

| Condition | Type / mechanism | Notes |
|---|---|---|
| `cluster.enabled` on a non-`raft` build | `ErrClusterRequiresRaftBuild` (`pkg/embeddednode/node_errors.go`) | "embeddednode: clustering requires building with -tags raft" |
| `cluster.enabled` with `datastore.mode` other than `standalone` | `Config.Validate` error | "cluster.enabled requires datastore.mode \"standalone\"" |
| `node_id` unset / `raft_address` unset / `peers` empty or malformed | `Config.Validate` error, or `*errs.Message` from `ClusterConfig.Members()` | e.g. `"cluster: peer %q is not in nodeID=address form"` |
| bootstrapping node's own `node_id` missing from `peers` (when `join=false`) | `Config.Validate` error | must list itself when bootstrapping |
| partial `raft_tls` (one or two of the three PEM paths set) | `ErrClusterRaftTLSIncomplete` (`pkg/config/config.go`) | all three or none |
| operator Raft TLS PEM file unreadable at boot | `*ErrRaftTLSRead{Field, Path, Err}` (`pkg/server/qrdb_node_cluster.go`) | files are read at boot, not at `Validate` time |
| no leader elected within 30s of boot | `*QRDBNodeError{Stage: "await cluster leader", ...}` (`pkg/server/qrdb_node.go`) | 250ms poll interval |
| write reaches a follower | `xkms.ErrNotLeader` / `AsNotLeader` (`pkg/xkms/errors.go`) | translated per transport, see api.md |
| write reaches a follower after a one-time input was used up | HTTP 409 (`refuseSpent`, `pkg/api/rest/leader_redirect.go`) | REST and QUIC; a used-up refresh token is HTTP 401 |
| membership mutation on a standalone node | HTTP 409 Conflict / gRPC `FailedPrecondition` (per the control-plane RPC, transport-native — not an xkms typed error) | no Raft group to reconfigure |
| leader endpoint lookup fails on a clustered node | `*xkms.ClusterLeaderEndpointError` (`pkg/xkms/errors.go`), carrying `ShardID` and `Protocol` and implementing `Unwrap() error` | the redirect omits the leader API address rather than failing |

## Configuration (`pkg/config/config.go:ClusterConfig`)

| Field | YAML Key | Env Var | Type | Description |
|-------|----------|---------|------|-------------|
| Enabled | `enabled` | `XKMS_CLUSTER_ENABLED` | bool | Turns on Raft clustering. Requires `Datastore.Mode == "standalone"`. |
| NodeID | `node_id` | `XKMS_CLUSTER_NODE_ID` | uint64 | This node's unique Raft replica ID within the shard. Must be non-zero and unique across the cluster. |
| ShardID | `shard_id` | `XKMS_CLUSTER_SHARD_ID` | uint64 | The Raft shard (group) identifier. Defaults to 1. |
| DeploymentID | `deployment_id` | `XKMS_CLUSTER_DEPLOYMENT_ID` | uint64 | Isolates clusters that share a network. Optional; defaults to 0. |
| RaftAddress | `raft_address` | `XKMS_CLUSTER_RAFT_ADDRESS` | string | This node's advertised address for Raft peer communication. |
| ListenAddress | `listen_address` | `XKMS_CLUSTER_LISTEN_ADDRESS` | string | The address to bind for Raft communication. Defaults to `RaftAddress`. |
| Peers | `peers` | `XKMS_CLUSTER_PEERS` | string | Comma-separated `nodeID=address` list of initial members. |
| MemberIdentities | `member_identities` | `XKMS_CLUSTER_MEMBER_IDENTITIES` | string | Comma-separated `nodeID=spki:<sha256-hex>` list of the other members' Raft identities. A bootstrapping node names every initial member, a joining node at least one existing member. |
| Join | `join` | `XKMS_CLUSTER_JOIN` | bool | `false` bootstraps a new cluster; `true` joins an existing one. |
| RaftTLS.{CACertFile,CertFile,KeyFile} | `raft_tls.*` | `XKMS_CLUSTER_RAFT_TLS_*` | string | Raft peer mTLS material; all three or none (`ErrClusterRaftTLSIncomplete` on a partial set). |
| RaftEnrollment.* | `raft_enrollment.*` | `XKMS_CLUSTER_RAFT_ENROLLMENT_*` | — | Auto-provisioned Raft mTLS — see user.md. |

Environment variables follow the `XKMS_<PATH>` rule (nesting joined by
underscores). Confirmed in real deployment fixtures
(`test/integration/cluster/docker-compose.yml`):
`XKMS_CLUSTER_ENABLED`, `XKMS_CLUSTER_NODE_ID`, `XKMS_CLUSTER_SHARD_ID`,
`XKMS_CLUSTER_RAFT_ADDRESS`, `XKMS_CLUSTER_LISTEN_ADDRESS`,
`XKMS_CLUSTER_PEERS`, `XKMS_CLUSTER_JOIN`,
`XKMS_CLUSTER_RAFT_TLS_CA_CERT_FILE`, `_CERT_FILE`, `_KEY_FILE`.
Every other `cluster.*` key resolves by the same rule (`registerEnvKeys`,
`pkg/config/load.go`).

### Validation (`Config.Validate`, `pkg/config/config.go:1919-1950`)

```go
if c.Cluster.Enabled {
	// ShardID defaults to 1 if zero.
	// datastore.mode must equal "standalone" (case-insensitive).
	// NodeID must be non-zero.
	// RaftAddress must be non-empty.
	// Peers must parse and be non-empty.
	// If !Join, Peers must include this node's own NodeID.
	// RaftTLS must be all-or-nothing (IsComplete()).
}
```

Raft mTLS provisioning precedence, highest first (`Server.resolveRaftMTLS`,
`pkg/server/qrdb_node_cluster.go`):

1. **Operator files** — `cluster.raft_tls.*` (all three set).
2. **TPM-attested ACME enroll-01** — `cluster.raft_enrollment.acme.enabled: true`,
   requires `raft_enrollment.key_backend: tpm2`. The runtime `TrustedCA` is
   the single cluster trust anchor; joining nodes prove identity via TPM
   attestation instead of receiving a shared CA key. See "Node identity
   from enroll-01" below for which joiners are named cluster members.
3. **Local CA** (default) — no ACME. The node key lives on
   `cluster.raft_enrollment.key_backend` (empty selects the `software`
   backend; `tpm2` / `pkcs11` keep it on the device). The `TrustedCA` issues
   the leaf through its `crypto.Signer` (`provisionTrustedCA`,
   `pkg/trust/clusterca/acme.go`), the same first-node path as ACME, so no
   mode writes a `ca-key.pem`. It needs `ca` configured
   (`*clusterca.ErrMissingOption`) and cannot join:
   `*clusterca.ErrLocalCAJoin` (join with ACME instead). The node key
   resolves through `Options.NodeKeyBackends` (`clusterca.NewNodeKeyBackends`,
   `pkg/trust/clusterca/backends.go`), independent of the CA-custody
   `Backends` seam: `software` is a store under `cluster-ca/node-key`, `tpm2`
   the node's TPM, any other name the daemon's backend of that name. A
   backend the node lacks fails with `*clusterca.ErrKeyBackendUnavailable`
   wrapping `*clusterca.ErrNodeKeyBackendNotConfigured` (or
   `*clusterca.ErrNoTPM`); nothing falls back to software. A restart reloads
   the same named key; only an ACME joiner signs with its TPM IDevID.

With `key_backend: pkcs11` the token is opened and logged in to before the
node, and the node signs with it for as long as it runs. A start that fails or
is cancelled, at any step, and a normal shutdown therefore close the node first
and the token after it, once (`Server.closeFailedStart`,
`pkg/server/server.go`). After a boot-completion
failure both stay open for the failed-boot listener and close with it.

### Node identity from enroll-01

A joiner's transport leaf carries `spiffe://<trust_domain>/node/<raft_address>`
only when the CA's ACME server can vouch for both halves of that name. The
pre-sign hook `handlers.NewClusterNodeURISANHook(trustDomain, members)`
(`pkg/acme/server/handlers/hooks_urisan.go`; re-exported as
`sdk/go/acme.NewACMEClusterNodeURISANHook`) stamps the URI when all of these
hold, and otherwise adds nothing:

- the order is a TCG-CSR-IDEVID order;
- the order carries one identifier and one authorization. The CSR may answer
  any `enroll-01` activation of its order, so with two devices the address
  could be one device's and the certified key the other's. A joiner orders one;
- `enroll-01` is the order's only validated challenge
  (`OrderPreSignHookContext.ValidatedChallenges`), so a TPM proved the key;
- the order's `permanent-identifier` is exactly one of the configured member
  addresses — host **and** port.

The hook grants the URI as a name, in `OrderPreSignHookContext.URIs`, and
returns no extension. The CA encodes it in the IDevID's one `subjectAltName`
extension, beside the two otherNames of TCG DevID v1 r12 §8.1; the IAK
certificate does not carry it. A hook that returns a finished `subjectAltName`
extension instead gets no certificate: the CA refuses it beside otherNames
(`pkg/ca/issuance.go`).

A name that a hook granted is in the certificate, or there is no certificate.
`withURISANs` (`hooks_urisan.go`) hands the names to the CA for a
TCG-CSR-IDEVID order and for an ordinary order. It aborts finalization before
anything is signed in two cases:

- a granted URI is nil, not absolute (as with an empty trust domain) or not an
  IA5String;
- a URI was granted and any hook returned a `subjectAltName` extension, which
  would take the place of the names.

The delivered chain is the IAK certificate, the IDevID certificate, then the
issuer that signed them and its parents up to the root. With
`cluster.raft_enrollment.cluster_ca_cn` set that issuer may be a sibling of the
CA's default issuer, so the server follows its own path (`clusterIssuerPath`,
`order_finalize.go`) and not the CA bundle, which is the default issuer's chain.
It reads that path before it signs. When a parent cannot be read, finalization
fails with an internal server error and nothing is signed.

`cmd/xkmsd` registers the hook only when `cluster.enabled` and
`raft_enrollment.acme.enabled` are both set, with `members` taken from
`cluster.peers` (`buildClusterPreSignHooks`, `cmd/xkmsd/acme.go`). The serving
node's `peers` must therefore list every node expected to join.

The joiner (`pkg/trust/clusterca`, `enrollJoiner`) sends its full
`RaftAddress` as the identifier and expects the same full address back. A
leaf without that URI fails the join with `*clusterca.ErrSPIFFEMismatch`
(`Expected`, `Got`) rather than running with an identity peers would refuse.
`enroll-01` dials the identifier's **host** on the challenge port (default
`8080`, `raft_enrollment.acme.challenge_port`), never the Raft port; the
identity it compares and records stays the full `host:port`.

The joiner takes intermediates from the bootstrapped anchor and from the
delivered chain (`adoptEnrollment`), and caches and presents its leaf with the
ones on a path that verified for both TLS client and TLS server authentication
(`verifyLeafAgainstAnchor`). An expired or one-sided intermediate in the anchor
bundle therefore does not hide its renewal in the delivered chain. A start from the cache and the first node's own certificate
follow the same rule. The roots of the bootstrapped anchor stay the only trust
anchors: a chain that ends at another root fails with
`*clusterca.ErrAnchorMismatch`, whatever root was delivered with it.

A joiner's `key_backend: tpm2` resolves through `NewNodeLocalBackends` to a
backend that exposes the shared TPM (`tpmNodeBackend`,
`pkg/trust/clusterca/backends.go`). enroll-01 needs the TPM itself, not only
its key provider; without it the join fails with `ErrNoTPM`.

enroll-01 installs the issued IAK certificate on the TPM. The TPM
configuration must name an IAK certificate NV handle (`iak.cert-handle`) or
the TPM must have a certificate store; otherwise the install fails.

### TrustedCA as go-qrdb's cluster CA (Key A)

go-qrdb signs node leaves, `ceremony-sign-csr` and the client trust pool with
its cluster CA, Key A. Wherever the `TrustedCA` is the cluster CA, xkmsd hands
it to the node with `qrdbnode.WithClusterCAKeyProvider` (go-xkms#1381):
`clusterca.KeyProvider` (`pkg/trust/clusterca/keyprovider.go`) has go-qrdb's
`cakey.Provider` method set and signs through the `TrustedCA`'s
`crypto.Signer`. No CA key bytes are read, returned or written.

`Server.trustedCAIsClusterCA` (`pkg/server/cluster_ca_keyprovider.go`) selects
it when `ca` is configured and the node is standalone, or clustered with
TrustedCA-issued Raft mTLS (ACME or local CA, any key backend). Operator files
(BYO-TLS, no Key A) keep go-qrdb's behaviour.

The node starts before the `TrustedCA`, whose stores live in it.
`initializeCA` binds the CA to the provider. Before that, Key A calls return
`*clusterca.ErrClusterCAUnbound`, and go-qrdb logs one "Key A is not yet
available" warning at boot. A signer that does not match its CA certificate
returns `*clusterca.ErrClusterCAKeyMismatch`.

Cluster CA key custody, at steady state (`raft_enrollment.ca_key_strategy`,
doc comment on `RaftEnrollmentConfig.CAKeyStrategy`, `pkg/config/config.go`;
full detail in [`ca-key-custody.md`](ca-key-custody.md)):

| Value | Custody model |
|---|---|
| `""` / `"barrier"` (default) | Software HA: the key is promoted into the replicated, **barrier-encrypted** datastore; every node loads and decrypts it with its own barrier, so any node can issue |
| `"hsm"` | Shared PKCS#11 HSM; key material never leaves it; every node signs through the same HSM by reference |
| `"tpm-kek"` | The replicated key is wrapped under a KEK derived from a cluster seed sealed to each node's own TPM, delivered via TPM credential activation during enrollment |

Cluster CA key protection at rest, before the datastore exists
(`raft_enrollment.ca_key_protection`, doc comment on
`RaftEnrollmentConfig.CAKeyProtection`):

| Value | Protection |
|---|---|
| `""` (auto) | TPM/HSM-sealed when available, else operator passphrase, else refused |
| `"tpm2"` / `"pkcs11"` | random keystore key sealed to the device, unattended |
| `"passphrase"` | PBES2 with `ca_key_passphrase` (supports `credential://`) |
| `"none"` | plaintext PKCS#8 — reported by `Config.ComplianceGaps`, so `cmd/xkmsd` refuses to start with it; reachable only by a program embedding `pkg/server` directly |

## qrdb-crypto-provider-seam

The detail behind the `qrdb-crypto-provider-seam` row of
[SPEC.md](../SPEC.md).

The providers:

- The cluster-CA `crypto.Signer` that `clusterca.KeyProvider`
  (`pkg/trust/clusterca/keyprovider.go`) exposes as go-qrdb's `cakey.Provider`
  (`qrdbsdk.CAKeyProvider`).
- The backend key providers, `types.KeyProvider` (`pkg/types/types.go`),
  tenant-scoped by `TenantScopedBackend.Signer`
  (`pkg/xkms/backend_tenant.go`).

They are passed in at node construction, `initEmbeddedQRDBNode` and
`newQRDBNode` in `pkg/server/qrdb_node.go`. The options wired against the
pinned go-qrdb v0.59.82-alpha:

- `node.WithClusterCAKeyProvider` (`pkg/server/cluster_ca_keyprovider.go`).
- `node.WithCertKeyProviderFactory`, whenever the trusted CA is the cluster
  CA, with the tenant login CA key factory
  (`pkg/server/tenant_ca_keyprovider.go`). It provisions each tenant's login
  CA key in the go-xkms backend under one go-qrdb lease per tenant. It
  replaces the login CAs go-qrdb stored in software before, so login
  certificates they issued must be re-issued.
- `node.WithSealStrategy` (`pkg/embeddednode/embedded_node.go`).
- `node.WithHeadSignerProvider`, the verifiable-log head signer, over the CA's
  key (`tlogHeadSignerOptions` in `pkg/server/qrdb_node.go`). Without a
  configured CA no provider is passed. The release builds carry the
  `qrdb_vlog` tag that compiles head signing in.
- `node.WithKeyDeliveryDecrypter`, on a clustered node: an `hpke.PrivateKey`
  whose DHKEM(P-256) key agreement runs in the backend that holds the Raft
  certificate key, as raw ECDH (`types.KeyAgreementProvider.DeriveKeyECDH`
  with `KDFAlgorithmRaw`). `qrdbKeyDeliveryDecrypter`
  (`pkg/server/qrdb_key_delivery.go`) builds it over the node key that cluster
  ACME provisioning names in `clusterca.Result.NodeKey`, passed as
  `embeddednode.KeyDeliveryResolver`.

Operator PEM files and the signing-only IDevID key pass no decrypter. A node
key its backend refuses key agreement on is logged and passes none. go-qrdb
then derives the decrypter from the PEM key or turns its cluster key plane
off; a software key never takes the hardware key's place.

Owed by go-qrdb: an `sdk/go` alias for `dek.Provider`, which
`node.WithDEKProvider` takes from `go-qrdb/pkg/dek`, and a seam for every
operation go-qrdb still performs in software.

Seams: provides go-qrdb (hardware providers into its seams); go-quicbaas's
SPEC carries the consumer side.

## Persistence

Every node's data is the same replicated `qrdb` datastore described in
[`../datastore/architecture.md`](../datastore/architecture.md);
clustering does not add a second store. The cluster CA's own bootstrap
keystore is the one exception — it must exist **before** the replicated
datastore does, so it lives node-local under
`<datastore.path>/cluster-ca` (`clusterCACacheSubdir`,
`pkg/server/cluster_ca_adopt.go`) in every TrustedCA mode, protected by the
seal strategies above rather than the barrier. The CA keys stay in that
sealed keystore and are used only through the TrustedCA's `crypto.Signer`; no
mode writes a `ca-key.pem`.

## Test strategy

- **Unit** — `pkg/config/cluster_test.go`; `pkg/server/cluster_ca_strategy_test.go`, `qrdb_node_cluster_test.go`,
  `qrdb_node_cluster_acme_test.go`,
  `node_seal_test.go`, `node_seal_simulator_test.go`,
  `tenant_node_barrier_test.go`; `pkg/embeddednode/node_standalone_test.go`,
  `node_options_test.go` (a standalone node starts and round-trips a write),
  `node_cluster_test.go` (three replicas built through `NewNode` form a
  cluster over Raft mTLS and replicate a write; run by CI's `build-raft`
  matrix); `pkg/xkms/servicer_cluster_test.go`
  (`ClusterLeaderEndpoint` standalone, clustered and error paths, and
  `Clustered`); `pkg/api/rest/handlers_auth_test.go` (the `/auth/me`
  `capabilities.cluster` flag, `TestCapabilityFlags_Cluster`);
  `cmd/xkmsctl/cluster_test.go`,
  `rebalance_test.go` (the qrdb-control-plane CLI path — see cli.md).
- **CI build-tag matrix** — the `build-raft` job (`.github/workflows/ci.yml`)
  builds and tests the `raft`-tagged binary across the codec tag matrix, so
  the clustered path is exercised on every change even though it is not the
  default build.
- **Integration** (`test/integration/cluster/`) — `cluster_test.go`,
  `cluster_cas_test.go`, `cluster_crypto_test.go`, `cluster_crypto_ops_test.go`,
  `cluster_resilience_test.go` (leader failover, node restart/rejoin),
  `standalone_test.go` (the standalone harness); membership and leadership
  are read from the node's admin-plane `/peers`; driven by
  `docker-compose.yml` (3 nodes) and `Dockerfile.xkmsd` (builds with
  `-tags "raft pkcs8 codec_cbor codec_json codec_msgpack"`).
- **Makefile target** — `integration-test-cluster`: "Run 3-node Raft cluster +
  standalone-server integration tests (crypto gen/sign/verify replication,
  public-key consistency, delete replication, leader failover, node
  restart/rejoin catch-up, standalone lifecycle)".
- **Node identity from enroll-01** — unit:
  `pkg/acme/server/handlers/hooks_urisan_test.go` (member, non-member,
  other challenge, port mismatch, second authorization),
  `cluster_member_san_test.go` (certificates issued through the hook and a CA
  together: one `subjectAltName`, two devices, the signing issuer's chain, and
  the hook results that abort finalization), `challenge_dial_host_test.go`
  (enroll-01 dials the identifier's host), `cmd/xkmsd/acme_test.go` (hook registration),
  `pkg/trust/clusterca/enrolled_chain_test.go` (a sibling cluster issuer,
  another root, another key), `pkg/trust/clusterca/acme_tpm_sim_test.go`
  (`TestNodeLocalBackends_ReusesSharedTPMForHardwareKeys`, `tpm_simulator`
  tag). Integration: `test/integration/clusterca/` — a first node advertises
  the anchor, and a joiner with a simulated TPM enrolls over enroll-01 against
  the CA's ACME server. A member gets its node URI; a non-member gets
  `ErrSPIFFEMismatch`. Run with `make integration-test-clusterca` (needs port
  `8080` free in the devcontainer).

## Observability

Cluster startup and membership are logged
(`s.logger.Info("qrdb engine started in-process", "clustered", ...)`,
`pkg/server/qrdb_node.go`); a failed advertisement only warns, it does not
fail startup. There is no cluster-specific metrics surface beyond what
go-qrdb's own node exposes; xkms adds no additional instrumentation.
