# Acceptance: kms-embedded-stores (SPEC row, issue #2621)

Source: the row text at docs/SPEC.md:112 (main dc3d7809b7) and
docs/plans/2621.md. The issue body could not be read from the lane
(`gh` has no credentials there), so the items are the row's clauses.
Merged slices: #2665, #2709.

Evidence lines are 1-based, on main dc3d7809b7. Rechecked on the row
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
called only by user invites; only the line numbers below drifted (now
cited on c9a67c651f), so item 6 is still blocked.

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | `NewEmbeddedService` takes the key-version store | MET | sdk/go/embedded.go:43 (`EmbeddedServiceConfig.KeyVersions`) | sdk/go/embedded_stores_test.go:25 `TestNewEmbeddedService_WiresKeyVersionAndPolicyStores`, :50 `TestNewEmbeddedService_NoStoresLeavesThemUnwired` |
| 2 | `NewEmbeddedService` takes the key-policy store | MET | sdk/go/embedded.go:47 (`EmbeddedServiceConfig.KeyPolicies`) | sdk/go/embedded_stores_test.go:25, :50 |
| 3 | `NewEmbeddedService` takes an audit logger | MET | sdk/go/embedded.go:52 (`EmbeddedServiceConfig.AuditLogger`), alias sdk/go/types_qrdb.go:317 (`QRDBNodeAuditLogger`) | sdk/go/embedded_audit_test.go:35 `TestNewEmbeddedService_WiresAuditLogger`, :55 `TestNewEmbeddedService_NoAuditLoggerLeavesItUnset` |
| 4 | It wires the stores as compose does | MET | sdk/go/embedded.go:121-125 (`SetKeyVersionStore`, `SetKeyPolicyStore`), the same calls as pkg/compose/compose.go:347-350 (the row cites :332-337, which drifted) | sdk/go/embedded_stores_test.go:25, :50 |
| 5 | The audit logger is wired into the service | MET | sdk/go/embedded.go:127-128 (`SetAuditLogger`) | sdk/go/embedded_audit_test.go:35, :92 `TestNewEmbeddedService_AuditedDecisionReachesLogger` |
| 6 | It audits every key operation the embedded service serves, through the key-use audit sink of `kms-key-use-audit` | UNMET | none: docs/SPEC.md has no `kms-key-use-audit` row and main has no key-use audit sink. pkg/xkms emits audit events only from `authorizeAudited` (pkg/xkms/service.go:446, :467), called only by user invites (pkg/xkms/servicer_user.go:158, :175); GenerateKey, Sign, Encrypt, Decrypt, wrap, unwrap and the other key operations emit none, on the embedded path or the server's (the gRPC `authorize` audit in pkg/api/grpc/service.go:206-228 is an authorization decision, not key use) | none |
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
