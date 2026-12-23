# Acceptance: kms-embedded-stores (SPEC row, issue #2621)

Source: the row text at docs/SPEC.md:121 and docs/plans/2621.md. The
issue body could not be read from the lane (`gh` has no credentials
there), so the items are the row's clauses. Merged slices: #2665, #2709,
#2930.

Evidence lines are 1-based, on main a33c1036f0 (2026-12-15), the last
recheck; the earlier rechecks (on main 90a622da4, e24fd9111, c9a67c651f,
df38eefdbd and 2ee369e35f) are in this file's git history. Every one
found the same: docs/SPEC.md has no `kms-key-use-audit` row, pkg/ and
sdk/go have no key-use audit sink, and items 1-5 and 7 hold with the
tests cited below, which pass under `make test-sdk-go`. Since
2ee369e35f, main changed only the issue citations in the docs/SPEC.md
rows (#3069) and the device permission family (#3039) among the paths below;
neither adds a key-use row or sink. Item 6 is still blocked.

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | `NewEmbeddedService` takes the key-version store | MET | sdk/go/embedded.go:43 (`EmbeddedServiceConfig.KeyVersions`) | sdk/go/embedded_stores_test.go:25 `TestNewEmbeddedService_WiresKeyVersionAndPolicyStores`, :50 `TestNewEmbeddedService_NoStoresLeavesThemUnwired` |
| 2 | `NewEmbeddedService` takes the key-policy store | MET | sdk/go/embedded.go:47 (`EmbeddedServiceConfig.KeyPolicies`) | sdk/go/embedded_stores_test.go:25, :50 |
| 3 | `NewEmbeddedService` takes an audit logger | MET | sdk/go/embedded.go:52 (`EmbeddedServiceConfig.AuditLogger`), alias sdk/go/types_qrdb.go:317 (`QRDBNodeAuditLogger`) | sdk/go/embedded_audit_test.go:35 `TestNewEmbeddedService_WiresAuditLogger`, :55 `TestNewEmbeddedService_NoAuditLoggerLeavesItUnset` |
| 4 | It wires the stores as compose does | MET | sdk/go/embedded.go:121-125 (`SetKeyVersionStore`, `SetKeyPolicyStore`), the same calls as pkg/compose/compose.go:357-360 (the row cites :332-337, which drifted) | sdk/go/embedded_stores_test.go:25, :50 |
| 5 | The audit logger is wired into the service | MET | sdk/go/embedded.go:127-128 (`SetAuditLogger`) | sdk/go/embedded_audit_test.go:35, :92 `TestNewEmbeddedService_AuditedDecisionReachesLogger` |
| 6 | It audits every key operation the embedded service serves, through the key-use audit sink of `kms-key-use-audit` | UNMET | none: docs/SPEC.md has no `kms-key-use-audit` row and main has no key-use audit sink. pkg/xkms emits audit events only from `authorizeAudited` (pkg/xkms/service.go:553, emit :574), called by user invites (pkg/xkms/servicer_user.go:158, :175) and the device verbs (pkg/xkms/servicer_devices.go:38), and from `auditDeletionProtectionCleared` (pkg/xkms/servicer_keymgmt.go:393-410), which records only the clearing of a key's deletion protection; GenerateKey, Sign, Encrypt, Decrypt, wrap, unwrap and the other key operations emit none, on the embedded path or the server's (the gRPC `authorize` audit in pkg/api/grpc/service.go:189-239 is an authorization decision, not key use) | none |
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

The row cannot move without an owner decision, and rechecking it
changes nothing: either the owner approves a `kms-key-use-audit` row
(its sink is then built under that row, and this row's last slice wires
the embedded key operations to it), or the owner amends this row to drop
the key-use audit clause, and the row ships as it stands on main.
