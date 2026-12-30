# Acceptance: kms-embedded-stores (SPEC row, issue #2621)

Source: the row text at docs/SPEC.md:121 and docs/plans/2621.md. The
issue body could not be read from the lane (`gh` has no credentials
there), so the items are the row's clauses. Merged slices: #2665, #2709,
#2930.

Evidence lines of items 1 to 5 and 7 are 1-based, on main a33c1036f0. Item 6
rests on the key-use audit sink of row `kms-key-use-audit`, which is on main.

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | `NewEmbeddedService` takes the key-version store | MET | sdk/go/embedded.go:43 (`EmbeddedServiceConfig.KeyVersions`) | sdk/go/embedded_stores_test.go:25 `TestNewEmbeddedService_WiresKeyVersionAndPolicyStores`, :50 `TestNewEmbeddedService_NoStoresLeavesThemUnwired` |
| 2 | `NewEmbeddedService` takes the key-policy store | MET | sdk/go/embedded.go:47 (`EmbeddedServiceConfig.KeyPolicies`) | sdk/go/embedded_stores_test.go:25, :50 |
| 3 | `NewEmbeddedService` takes an audit logger | MET | sdk/go/embedded.go:52 (`EmbeddedServiceConfig.AuditLogger`), alias sdk/go/types_qrdb.go:317 (`QRDBNodeAuditLogger`) | sdk/go/embedded_audit_test.go:35 `TestNewEmbeddedService_WiresAuditLogger`, :55 `TestNewEmbeddedService_NoAuditLoggerLeavesItUnset` |
| 4 | It wires the stores as compose does | MET | sdk/go/embedded.go:121-125 (`SetKeyVersionStore`, `SetKeyPolicyStore`), the same calls as pkg/compose/compose.go:357-360 (the row cites :332-337, which drifted) | sdk/go/embedded_stores_test.go:25, :50 |
| 5 | The audit logger is wired into the service | MET | sdk/go/embedded.go:127-128 (`SetAuditLogger`) | sdk/go/embedded_audit_test.go:35, :92 `TestNewEmbeddedService_AuditedDecisionReachesLogger` |
| 6 | It audits every key operation the embedded service serves, through the key-use audit sink of `kms-key-use-audit` | OPEN: the closing test | sdk/go/embedded.go (`EmbeddedServiceConfig.KeyUseAudit`, passed as `ServiceConfig.KeyUseAudit`); pkg/xkms/key_use_audit.go (`SetKeyUseAuditLogger`, `auditKeyUse`) | sdk/go/embedded_key_use_audit_test.go `TestEmbeddedKeyUseAudit_ActorIsTheLocalService`, `TestEmbeddedKeyUseAudit_CallerIdentityIsKept`, `TestEmbeddedKeyUseAudit_NoSinkFailsClosed`, `TestEmbeddedKeyUseAudit_ConcurrentFirstUseHasTheSink`; the test over every operation is slice 1 of docs/plans/2621.md |
| 7 | sdk/go re-exports `BuildKeyPolicyStore` | MET | sdk/go/keypolicy.go:35 | sdk/go/embedded_stores_test.go:69 `TestBuildKeyPolicyStore_NilDAOFactory` |
| 8 | The OIDC credential service on the embedded path is a later row | MET (out of scope) | nothing to build in this row | none |

## Result

ROW OPEN: item 6 has its sink and its wiring on main and waits for the test
over every key operation (docs/plans/2621.md, slice 1). The row is `shipped`
when that test is on main.
