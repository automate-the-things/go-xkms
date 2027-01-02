# Trust Roots — Architecture

> **Status: NORMATIVE** · Feature: `trust-roots` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

Every verifier in the stack needs anchors: the CA bundle, TCG EK manufacturer
roots, the Google hardware attestation root, IDevID issuers and image signers.
Before this feature each consumer found its own, and the only classified store
was xkey's, local to one desktop. A server had no persisted, operator-managed
place to keep them.

## Shape chosen: one purpose-classified store on a qrdb DAO

The store is xkey's truststore, moved with its history to
`pkg/attestation/truststore`, and persisted through go-qrdb's DAO layer
(`go-qrdb/sdk/go` only).

- **Purpose taxonomy** (`types.go:22-69`): `general`, `tpm-manufacturer`,
  `android-hardware`, `user-ca`, `bootstrap-ca`, `idevid-issuer`,
  `image-signer`, `vm-vendor`, `authenticator-maker`, and `synced`, the
  quarantine. `ClassifyCertificate` never files a root as
  `authenticator-maker`: the operator names that purpose at the import.
- **Classification** (`ClassifyCertificate`, `classify.go:62`) files a
  certificate the caller did not classify. `android-hardware` is granted only to
  a certificate byte-identical to the embedded Google root (`config.go:31`),
  never on issuer names or extensions a minter controls. `vm-vendor`
  (`isVMVendorRoot`, `classify.go:115`) is a self-signed CA named as AMD's ARK
  or Intel's SGX Root CA, tested before the TPM manufacturer names so that the
  Intel root never files as `tpm-manufacturer`.
- **Quarantine** is the `synced` purpose. A quarantined root stays listed but
  anchors nothing: `IsAnchorPurpose` is false for it (`types.go:96`), and
  `Anchors(synced)` returns `ErrNotAnchorPurpose` (`dao_store.go:659-661`).
- **Persistence** is `DAOStore` (`dao_store.go:44`) over the `trust_roots`
  database, entity type `trust_certs` (`dao_store.go:34`, `:37`). The entity ID
  is a hash of the fingerprint (`NewDAOStore`, `dao_store.go:92`). The same
  database holds the signed lists (`trust_root_lists`) and the write guard
  (`trust_root_write_guard`).
- **Removal is a tombstone.** `Delete` (`dao_store.go:1442`) marks the record
  `removed` rather than erasing it, so a root an operator removed is not
  brought back by the config import on the next start.
- **Config roots are tracked.** A root the node's configuration imports is
  recorded `config_seeded` (`entity.go`); the seed commits all its records in
  one guarded batch against the records it read (`SeedConfig`,
  `dao_store.go:345`; `commitSeed`, `:401`), retried a
  bounded number of times, ending with `ErrConfigSeedConflict` instead of
  spinning. Both fields are
  `omitempty`, so a record written before they existed still matches.
- **Verbs**: list, get, import, quarantine and remove, served by
  `XKMSService` (`pkg/xkms/servicer_trust_roots.go`) on every transport. See
  [api.md](api.md).

Rejected alternatives:

- **Keep the store in xkey.** Rejected: servers, peergate and go-quicbaas need
  the same anchors, and root may not import xkey.
- **A file or KV store of xkms's own.** Rejected: go-qrdb is the one datastore;
  a second store is what the SPEC forbids.
- **An unclassified pool.** Rejected: an image signer must not anchor a TLS
  chain, and an EK root must not anchor an image. The purpose is the trust
  decision.

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| `TrustStore`, `CertPurpose`, `ClassifyCertificate`, import, `DAOStore` | `pkg/attestation/truststore` | go-xkms |
| Verbs | `pkg/xkms/servicer_trust_roots.go`, `pkg/api/*` | go-xkms |
| `trust_roots:*` permissions, scope and grants | `pkg/auth`, `pkg/apimodule` | go-xkms (declared into go-qrdb's registry) |
| DAO, database, pagination | `go-qrdb/sdk/go` (`DAOFactory`, `GenericDAO`) | **go-qrdb** |
| Composition | `pkg/compose` (`BuildTrustRootStore`, `builders.go:130`) | go-xkms |

## Data flow

```
transport (REST / gRPC / QUIC / Unix / MCP / embedded)
  → permission gate: trust_roots:<action>, ScopeCross
  → XKMSService.TrustRoot*  → qrdbsdk.IdentityIsSystemTenant
  → DAOStore → qrdbsdk GenericDAO → database "trust_roots"
```

`compose.Build` builds the store whenever a DAO factory exists
(`pkg/compose/compose.go:340-343`), lists its database in `Databases`
(`:235`) and wires it into the service (`:459-460`). The server builds the same
store for its own readers (`initializeTrustRootStore`, `pkg/server/server.go:2214-2227`).

## Trust boundaries

- **The store is platform state.** Every verb refuses a tenant-scoped caller
  before it touches the store (`trustRootStore`,
  `pkg/xkms/servicer_trust_roots.go:40-42`), and the permissions are declared
  `ScopeCross` (`crossScopedPermissions`,
  `pkg/apimodule/module_scopes.go:259-266`). A tenant cannot see or change the
  platform's anchors.
- **Quarantine fails closed.** A root received from a peer (pairing, sync) is
  recorded as `synced` and anchors nothing until an operator classifies it.
- **An import never reclassifies.** A certificate already held is skipped and
  keeps its purpose, so re-importing a bundle cannot promote a quarantined
  root.

## Readers

Readers take a `truststore.PurposeLister` (`import.go:111`), which
`DAOStore.CertificatesByPurpose` (`dao_store.go:927`) satisfies, and ask for
one purpose. A reader that anchors a chain refuses `synced` itself
(`IsAnchorPurpose`), as `Anchors` does.

| Reader | Where | Purpose read | Test |
|---|---|---|---|
| Peer gate (server) | `pkg/server/peer_gate.go:89`, store from `server.go:2224` | `idevid-issuer` | `TestAttestedCallerGate_ReadsTheLiveTrustRootStore` (`pkg/server/peer_gate_anchors_test.go:47`) |
| Peer gate (module) | `pkg/apimodule/module_peergate.go:150` | `idevid-issuer` | `TestAttestedCallerAnchors_FromPersistedStore` (`pkg/apimodule/module_peergate_anchors_test.go:76`) |
| Attestation verifier, purpose pools | `pkg/attestation/purpose.go:84`, `:368` | `tpm-manufacturer`, `android-hardware`, `idevid-issuer`, or the caller's purpose | `TestWithTrustStore_BacksPurposeChecks` (`pkg/attestation/purpose_test.go:244`) |
| Attestation verifier, chain anchors | `pkg/attestation/verifier.go:264` | the format's chain purpose | `TestVerifyChainAnchored_QuarantinedPurposeRefused` (`pkg/attestation/verifier_anchor_snapshot_test.go:118`) |
| Configured attestation verifiers | `pkg/config/attestation.go:164` (`Verifiers`, `:94`) | `tpm-manufacturer` for the TPM formats, `android-hardware` for Android key; any other format anchors at its configured roots only | `TestAttestationConfigVerifiers_ChainAnchoredOverPersistedStore` (`pkg/config/attestation_chain_store_test.go:85`) |
| Image verification | `pkg/image/verifier.go:175`; SDK `NewImageVerifier`, `sdk/go/image.go:183` | `image-signer` | `TestVerifier_VerifyImage_PersistedTrustRootStore` (`pkg/image/verifier_truststore_test.go:61`) |
| go-xkms appraisal, withdrawal of `ak-root` and `ek-root` endorsements and of the endorsement intermediate | `pkg/attestation/appraisal/verifier.go:1753` (`WithPlatformRoots`, `:659`); SDK `WithAttestationPlatformRoots` | `synced`: an endorsed ak-root the store quarantines anchors no attestation key | `TestVerifier_PlatformQuarantinedAKRootRefused` (`pkg/attestation/appraisal/verifier_platform_roots_test.go:91`) |
| VM evidence (SEV-SNP reports, TDX quotes) | `pkg/attestation/vmevidence/verifier.go:133` (row confidential-vm-provider) | `vm-vendor` | `TestVerifySNP_ReadsTheStoreOnEveryCall` (`pkg/attestation/vmevidence/snp_test.go:141`) |
| Key-use evidence (a PIV card's slot attestation, a passkey's registration) | `pkg/attestation/keyuse/keyuse.go:141` (row `vault-factor-rule`); nothing in the server calls it yet | `authenticator-maker` | `TestEvidence_RemovedRootNoLongerVerifies` (`pkg/attestation/keyuse/keyuse_test.go:122`) |

Not readers of this store:

- **TCG EK chain checks in the CA** (`pkg/ca/tcg_ek_trust.go:77-84`) build a
  file truststore from the CA's own `trust-anchors` configuration.
- **DICE chains** anchor at the roots configured for the `dice` format; no
  store purpose maps to it (`formatChainPurpose`,
  `pkg/config/attestation.go`).

The appraiser still anchors on the tenant's `ak-root` and `ek-root`
endorsements; the store only withdraws them (`platformRootSnapshot` in
`dao_store.go`, read through `rootsnapshot.Read`). A `DAOStore` answers its
quarantine, removals and list positions as one snapshot. A root is withdrawn
when:

- the `tpm-manufacturer` list drops it; only a
  newer list of that purpose restores it. A list of another purpose (for
  example `image-signer`) neither withdraws nor restores a root for this
  judgement: an authority's list speaks for its own purpose;
- it is quarantined (a `synced` record or a root of the quarantine list),
  whatever list carries it: a list grant never lifts a quarantine, only the
  operator does;
- it is removed (a tombstone) or dropped by the quarantine list, and the
  current `tpm-manufacturer` list does not carry it.

A quarantine is never refused: it withdraws the root by its fingerprint from
every purpose, the roots a held list of any purpose carries included, so the
list's grant does not keep a quarantined root anchoring. The removal of a
quarantined root a held list of any purpose carries is refused (a failed
precondition, `errRootListManaged`): its tombstone would not withdraw a root
a list carries, so the removal would lift the quarantine and give the list's
grant back. The
snapshot reports the positions of the quarantine and `tpm-manufacturer` lists
only, the lists its withdrawals are judged by.

`WithPlatformRoots` also takes a store of another type. The appraiser
(`withdrawnPlatformRoots`, `pkg/attestation/appraisal/verifier.go:1753`) reads
it by what it offers:

- A store with a `PlatformRootSnapshot(ctx)` method is read by that one call.
  It returns the quarantined fingerprints, the removed fingerprints and the
  list positions, all from one state of the store. The store the compose
  package wires has this method.
- A store without it that has `RootListPositions`
  (`truststore.RootListPositioner`, for example an adapter that embeds a
  `*DAOStore`) is read with `CertificatesByPurpose(synced)` and
  `RemovedFingerprints`, and its positions are read before and after. The read
  is repeated until both positions are the same. Positions that differ in all
  of five reads fail the appraisal.
- Any other `PlatformRootLister` is read with the same two methods, the
  quarantine once before and once after the removals. The result then names no
  list position.

An error of any of these reads fails the appraisal with a `*StoreError`. A
store that holds signed lists, or whose roots change while it serves, should
have the snapshot method.

The snapshot of a `DAOStore` reads the lists again after the individual records and repeats
the whole read when a list was applied or a root record changed in between, so
an older list is never paired with a newer removal. A store that keeps
changing through five reads is a storage-read error. A held list one of whose roots no longer parses
cannot be replaced (storage-read error), and the quarantine read fails when a
quarantined record's certificate no longer parses.

`RemovedFingerprints` stays store-wide: it reports every signed list's
withdrawals, whatever the purpose, and the tombstones of roots the
`tpm-manufacturer` list does not carry, so a caller holding its own copy of a
root learns it was withdrawn. A list of another purpose carrying a removed
root never hides its tombstone: that list speaks for its own purpose only.
Each service the composed stores are wired into appraises against its own
trust-root store.

An appraisal with no store wired fails with store-unavailable rather than
reading no withdrawals; once a composed appraiser is served, it reads only the
service's store and never falls back to the store first composed. Writes to the store (add, reclassify, remove, seed,
list apply) hold one store-wide write guard, so an ownership check and a
racing list apply cannot interleave.

The end-to-end suite is `test/integration/trust-roots`
(`make integration-test-trust-roots`): import, list and get for every
purpose, quarantine stopping a chain from verifying, removal holding across a
restart (config roots included), and tenant refusal for every verb.
Signed lists have their own suite, `test/integration/trust-root-list-sync`
(`make integration-test-trust-root-list-sync`): a newer list replaces a
purpose's roots across a restart, refused lists change nothing, and an
appraisal names the list position it used.

## Signed trust-root lists

An authority can publish the roots of one purpose as a signed list.
`DAOStore.ApplyRootList` (`rootlist_dao.go:93`) replaces the roots of that
purpose with the list's. The lists of other purposes are not touched. This is
a Go API: no transport verb, command or configuration key applies a list.

- **Format.** The list is a DSSE envelope with payload type
  `application/vnd.xkms.trust-root-list+json`. The payload names the
  `purpose`, a `sequence` that starts at 1, `issued_at`, and the `roots` as DER
  certificates, at most 1024, each a CA certificate.
- **Authority.** The caller passes the purpose and the authority's certificate
  (`RootListAuthority`). The signature's `keyid` is the SHA-256 fingerprint of
  that certificate. ECDSA (P-256, P-384, P-521), Ed25519 and RSA-PSS keys
  verify. The operator's and the tenant's crypto policy, when the caller sets
  them there, judge the signature as a `signed-document`. A list they refuse
  changes neither the roots nor the position.
- **Replacement.** The whole list is one record, replaced in one swap. Only a
  list newer than the held one is accepted. A root the newer list drops is
  recorded as withdrawn.
- **Position.** `RootListPosition` returns the purpose, authority, sequence,
  digest and issue time of the held list. An appraisal result names the lists
  it judged by in `trust_root_lists`.

The end-to-end suite is `test/integration/trust-root-list-sync`
(`make integration-test-trust-root-list-sync`).

## What this feature deliberately does not do

- It does not verify chains. Verifiers take anchors from it.
- It does not install roots into the OS store. That stays in xkey.
- It does not hold tenant CA bundles. Those are the tenant CA's.
