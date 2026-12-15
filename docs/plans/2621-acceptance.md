# Acceptance: kms-embedded-stores (SPEC row, issue #2621)

Source: the row text at docs/SPEC.md:121 (main df38eefdbd) and
docs/plans/2621.md. The issue body could not be read from the lane
(`gh` has no credentials there), so the items are the row's clauses.
Merged slices: #2665, #2709, #2930.

Evidence lines are 1-based, on main df38eefdbd. Rechecked on the row
branch after main 90a622da4 merged in (2df773386, 2026-12-12): the cited
lines are unchanged, docs/SPEC.md still has no `kms-key-use-audit` row,
and neither pkg/ nor sdk/go has a key-use audit sink. Rechecked again
against main e24fd9111 (2026-12-12, not merged in): main's diff since
90a622da4 adds no `kms-key-use-audit` row to docs/SPEC.md and no audit
emission to pkg/xkms or sdk/go (its audit changes are in xkey and the
changelog only), so item 6 is still blocked. Rechecked on the row branch after main
c9a67c651f merged in (5293caa6dd, 2026-12-15): docs/SPEC.md still has no
`kms-key-use-audit` row (the #2782 SPEC batch adds none), pkg/ and
sdk/go still have no key-use audit sink, and `authorizeAudited` is still
called only by user invites; only the line numbers below drifted, so item 6 is still blocked.
Rechecked on the row branch after main df38eefdbd merged in (d2345444f1,
2026-12-15): docs/SPEC.md still has no `kms-key-use-audit` row, and pkg/
and sdk/go still have no key-use audit sink. Main added two audit
emitters since c9a67c651f, neither a key-use sink: `authorizeAudited` is
now also called by the device verbs (an authorization decision), and
`auditDeletionProtectionCleared` records only the clearing of a key's
deletion protection. The `make test-sdk-go` tests cited below pass on
d2345444f1. Lines below are cited on df38eefdbd; item 6 is still
blocked. Rechecked on the row branch after main 2ee369e35f merged in
(b765e2fbc1, 2026-12-15): main's diff since df38eefdbd touches only
sdk/go/truststore/truststore.go among docs/SPEC.md, pkg/xkms, pkg/compose
and sdk/go, so the lines cited below are unchanged; docs/SPEC.md still has
no `kms-key-use-audit` row, pkg/ and sdk/go still have no key-use audit
sink, and `make test-sdk-go` passes on the merge. Item 6 is still blocked.

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | `NewEmbeddedService` takes the key-version store | MET | sdk/go/embedded.go:43 (`EmbeddedServiceConfig.KeyVersions`) | sdk/go/embedded_stores_test.go:25 `TestNewEmbeddedService_WiresKeyVersionAndPolicyStores`, :50 `TestNewEmbeddedService_NoStoresLeavesThemUnwired` |
| 2 | `NewEmbeddedService` takes the key-policy store | MET | sdk/go/embedded.go:47 (`EmbeddedServiceConfig.KeyPolicies`) | sdk/go/embedded_stores_test.go:25, :50 |
| 3 | `NewEmbeddedService` takes an audit logger | MET | sdk/go/embedded.go:52 (`EmbeddedServiceConfig.AuditLogger`), alias sdk/go/types_qrdb.go:317 (`QRDBNodeAuditLogger`) | sdk/go/embedded_audit_test.go:35 `TestNewEmbeddedService_WiresAuditLogger`, :55 `TestNewEmbeddedService_NoAuditLoggerLeavesItUnset` |
| 4 | It wires the stores as compose does | MET | sdk/go/embedded.go:121-125 (`SetKeyVersionStore`, `SetKeyPolicyStore`), the same calls as pkg/compose/compose.go:357-360 (the row cites :332-337, which drifted) | sdk/go/embedded_stores_test.go:25, :50 |
| 5 | The audit logger is wired into the service | MET | sdk/go/embedded.go:127-128 (`SetAuditLogger`) | sdk/go/embedded_audit_test.go:35, :92 `TestNewEmbeddedService_AuditedDecisionReachesLogger` |
| 6 | It audits every key operation the embedded service serves, through the key-use audit sink of `kms-key-use-audit` | UNMET | none: docs/SPEC.md has no `kms-key-use-audit` row and main has no key-use audit sink. pkg/xkms emits audit events only from `authorizeAudited` (pkg/xkms/service.go:553, emit :574), called by user invites (pkg/xkms/servicer_user.go:157, :174) and the device verbs (pkg/xkms/servicer_devices.go:36), and from `auditDeletionProtectionCleared` (pkg/xkms/servicer_keymgmt.go:392-410), which records only the clearing of a key's deletion protection; GenerateKey, Sign, Encrypt, Decrypt, wrap, unwrap and the other key operations emit none, on the embedded path or the server's (the gRPC `authorize` audit in pkg/api/grpc/service.go:189-239 is an authorization decision, not key use) | none |
| 7 | sdk/go re-exports `BuildKeyPolicyStore` | MET | sdk/go/keypolicy.go:35 | sdk/go/embedded_stores_test.go:69 `TestBuildKeyPolicyStore_NilDAOFactory` |
| 8 | The OIDC credential service on the embedded path is a later row | MET (out of scope) | nothing to build in this row | none |

## Result

ROW OPEN: item 6 is unmet. It names the sink of row `kms-key-use-audit`,
and that row does not exist in docs/SPEC.md and has not landed a sink.
Building a key-use audit sink here would build another row's feature,
which this row does not own (docs/plans/2621.md, Out of scope). The row
stays `planned` until `kms-key-use-audit` is added and lands its sink;
then the last slice wires every embedded key operation through it
(docs/plans/2621.md slice 3).
