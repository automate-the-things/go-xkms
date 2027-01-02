# Trust Roots — Engineering

> **Status: NORMATIVE** · Feature: `trust-roots` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface

`pkg/attestation/truststore`:

| Name | Where | Contract |
|---|---|---|
| `NewDAOStore(*qrdbsdk.DAOFactory) (*DAOStore, error)` | `dao_store.go:92` | opens the `trust_roots` database; a DAO failure, or a storage without guarded batches, is `ErrDAOCreation` |
| `(*DAOStore).Add` | `dao_store.go:168` | classifies with `ClassifyCertificate` unless `opts.Purpose` is set; a held certificate is `ErrCertificateExists`; the write is compare-and-swap guarded |
| `(*DAOStore).ImportPEM` | `dao_store.go:467` | adds every `CERTIFICATE` block; returns `ImportResult{Added, Skipped}`, held certificates counted as skipped |
| `(*DAOStore).SeedConfig` | `dao_store.go:345` | imports the attestation config's roots at startup, apart from `Add`: a held root keeps its purpose (a quarantine wins) and is marked `config_seeded`; a removal tombstone refuses the seed; every root is validated before any write, and all the seed's writes commit in one guarded batch, so a failed seed publishes nothing |
| `ErrConfigSeedConflict` | `dao_store.go:478` | the config import's batch lost to a writer changing a record it read on every attempt (bounded by `maxConfigSeedAttempts`); a cancelled context returns its own error |
| `ErrStoreConflict` | `dao_store.go:484` | a write lost its compare-and-swap to another writer on every attempt |
| `(*DAOStore).SetPurpose` | `dao_store.go:513` | reclassifies one root; quarantine is `SetPurpose(…, PurposeSynced)` |
| `(*DAOStore).Anchors` | `dao_store.go:659` | the certificates of an anchor purpose; `ErrNotAnchorPurpose` for `synced` |
| `(*DAOStore).CertificatesByPurpose` | `dao_store.go:927` | `truststore.PurposeLister` (`import.go:111`), the interface every reader takes; classifies only, so an anchoring reader refuses `synced` itself |
| `(*DAOStore).Get`, `GetByPurpose`, `List`, `Delete`, `Page`, `Close` | `dao_store.go:671-1563` | read, filter, list, remove (a tombstone), cursor-page, close |
| `ClassifyCertificate` | `classify.go:62` | purpose from the certificate's contents |
| `ParsePurpose`, `IsValidPurpose`, `IsAnchorPurpose` | `types.go:88-102` | the taxonomy checks |
| `Fingerprint` | `truststore.go:116` | lowercase hex SHA-256 of the DER certificate |
| `(*DAOStore).ApplyRootList(ctx, RootListAuthority, signed)` | `rootlist_dao.go:93` | verifies a signed list and replaces the roots of its purpose; see [architecture.md](architecture.md#signed-trust-root-lists) |
| `(*DAOStore).RootListPosition`, `RootListPositions` | `rootlist_dao.go:244`, `:257` | the position of the held list of one purpose, or of every held list |
| `(*DAOStore).RemovedFingerprints` | `dao_store.go:1023` | the fingerprints of withdrawn roots |
| `RootListAuthority`, `RootList`, `RootListEnvelope`, `RootListPosition` | `rootlist.go:75-113` | the authority with the crypto policies its signature must satisfy, the payload, the DSSE envelope and the held position |
| `RootListPAE`, `RootListPayloadType` | `rootlist.go:124`, `:35` | the bytes an authority signs, and the payload type |
| `ErrRootListUnsigned`, `ErrRootListAuthority`, `ErrRootListStale`, `ErrRootListInvalid` | `rootlist.go:43-57` | no signature; another key or purpose than the authority's; not newer than the held list; malformed |

`pkg/xkms`: `SetTrustRootStore`, `TrustRootStore` and the five
`TrustRoot*` methods (`servicer_trust_roots.go:34-158`), the
`transport.TrustRootServicer` contract (`pkg/api/transport/servicer.go:344`).

`pkg/compose`: `BuildTrustRootStore` (`builders.go:130`), feature
`FeatureTrustRoots` (`errors.go:78`), `Stores.TrustRoots`
(`compose.go:198`).

`sdk/go`: type aliases `TrustRoot`, `TrustRootRequest`,
`TrustRootListRequest`, `TrustRootListResponse`, `TrustRootImportRequest`,
`TrustRootImportResponse` (`xkms.go:641-646`, `transport/types.go:406-417`)
and `transport.TrustRootService` (`transport/client.go:42`).

## Invariants

- A fingerprint is 64 lowercase hex characters (`validateFingerprint`,
  `file.go:724`); anything else is `ErrInvalidFingerprint` before the store is
  read.
- One entity per certificate: the entity ID is derived from the fingerprint,
  so a second import of the same DER is skipped, never duplicated, and keeps
  its purpose.
- Every verb checks the caller is platform-scoped before the store is
  consulted, so an unwired store and a tenant caller cannot be told apart by a
  tenant.
- The store is held in an atomic pointer on `XKMSService`; wiring it is safe
  while serving.
- After `Close` every operation returns `ErrStoreClosed`.

## Error semantics

One table, `apierrors.TrustRootSentinelClasses`
(`pkg/api/apierrors/tables.go:138`), maps every error for every transport:

| Error | Class | REST | gRPC | MCP |
|---|---|---|---|---|
| `xkms.ErrNotConfigured`, `truststore.ErrStoreClosed` | Unavailable | 503 | `Unavailable` | service unavailable |
| `xkms.ErrNilRequest`, `ErrInvalidCertificate`, `ErrInvalidFingerprint`, `ErrInvalidPurpose` | InvalidArgument | 400 | `InvalidArgument` | invalid params |
| `ErrCertificateNotFound` | NotFound | 404 | `NotFound` | not found |
| `ErrCertificateExists` | AlreadyExists | 409 | `AlreadyExists` | duplicate |
| a change to a root a signed list manages | FailedPrecondition | 409 | `FailedPrecondition` | internal error |
| tenant-scoped caller (`*xkms.TenantBindingError`, unwraps to `qrdbsdk.ErrTenantMissing`) | NotFound | 404 | `NotFound` | not found |

A malformed REST import body is 400 before the service is called. Anything
unclassified is an internal error, `ErrStoreConflict` and
`ErrConfigSeedConflict` included.

## Configuration

None. The store is composed whenever the node has a DAO factory; its database
`trust_roots` is in `compose.Databases`.

## Persistence

Database `trust_roots`, entity type `trust_certs` (`TrustCertEntity`,
`entity.go:20`): fingerprint, purpose, subject, issuer, algorithm, validity,
PEM, source and added-at, plus `config_seeded` (the node's configuration
imported it) and `removed` (a tombstone, so a removed config root is not
re-imported at the next start). Both are `omitempty`: a record written before
they existed compares equal in the DAO's compare-and-swap. No migration: the
store starts empty.

The same database holds `trust_root_lists`, one record per purpose with the
held signed list, and `trust_root_write_guard`, the record every write of the
store is guarded by.

## Permissions

`trust_roots` (`pkg/auth/permissions.go:131`) with `list`, `get`, `import`,
`update` (quarantine) and `delete`. xkms owns the names and declares each
`ScopeCross` (`crossScopedPermissions`,
`pkg/apimodule/module_scopes.go:259-266`). All five are governance
permissions (`governancePermissions`, `module_grants.go:211`, `:224-228`), granted to
go-qrdb's built-in Admin role with the other module permissions
(`module_grants.go:101`); Auditor, and Operator through it, hold `list` and
`get` only (`module_grants.go:194-195`, `:175`). User holds none.

## Test strategy

- `pkg/attestation/truststore`: the moved store, import, classification and
  quarantine tests, run over `testutil.NewMemoryDAOFactory()`;
  `dao_store_seed_test.go` adopts a record written without `config_seeded` and
  `removed`, and bounds a swap that never wins.
- `pkg/xkms/servicer_trust_roots_test.go`: DAO round trip, a duplicate
  import keeping its purpose, quarantine refusal (`Anchors(synced)`), bad
  input, tenant refusal, unwired store.
- `pkg/api/grpc`, `pkg/api/rest`: each verb through its handler, and the
  error mapping table above.
- The authorization golden tables in `pkg/api/grpc`, `pkg/api/rest` and
  `pkg/api/mcp`, and `pkg/api/authz_consistency_test`, pin the permission of
  every verb on every transport.
- `pkg/compose`: the store is built and wired when DAOs exist, and its absence
  is typed when they do not.
- Each reader's own test, named in
  [architecture.md](architecture.md#readers).
- `test/integration/trust-roots` (build tag `integration`, target
  `make integration-test-trust-roots`): the module verbs over an on-disk
  datastore reopened as a restart — import, list and get per purpose,
  quarantine stopping a chain from verifying, removal holding across a restart
  for operator and config roots, and tenant refusal for every verb.
- `test/integration/trust-root-list-sync` (build tag `integration`, target
  `make integration-test-trust-root-list-sync`): signed trust-root lists
  applied over an on-disk datastore reopened as a restart — a newer list
  replacing a purpose's roots, the held list position surviving the restart,
  older, unsigned and foreign-authority lists refused without change, and an
  appraisal naming the list position it judged the attestation key's root by.

## Use from xkey

xkey reaches the trust store only through `sdk/go`:

- **Standalone.** The embedded transport runs over xkey's local store. That store is a `FileStore` from `sdk/go/truststore`, or a `BackendStore` (`truststore.NewBackendStore`) on the barrier.
- **Against a server.** The remote transport uses the server's store through the `TrustRootService` verbs (`sdk/go/transport/client.go`).

No xkey file imports the raw `pkg/attestation/truststore`. The test `TestXkeyDoesNotImportRawTrustStore` in go-xkey (`pkg/attestation/import_boundary_test.go`) holds that boundary.
