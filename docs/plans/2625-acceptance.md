# Acceptance: verifier-appraisal-seam (#2625)

Row: `docs/SPEC.md:153` on main `7122f3408`, merged into this branch. Main
`e24fd9111..7122f3408` brings #2809 (verifier-consolidation slice 1: signed
results, the measurement log and launch approval), which moved
`pkg/attestation/appraisal/verifier.go` and `host.go` and grew
`sdk/go/attestation_appraisal.go`; their citations below and in
`docs/attestation-verifier/` are refreshed to it. `container.go`, `store.go`,
`pkg/xkms/servicer_attestation.go`, the cited tests and the cited
`architecture.md` lines are unchanged. The items are the clauses of the row
text. Issue #2625 quotes the same row text and carries no checklist; its one
other demand, the row plan in `docs/plans/2625.md`, is on this branch. Line
numbers are 1-based.

| # | Item | Status | Evidence (code) | Evidence (test) |
|---|------|--------|-----------------|-----------------|
| 1 | The go-quicbaas appraisal code moved into `pkg/attestation/appraisal` with its history: the lineage enters at merge `9a146f6d7`, oldest carried-over commit `3a7666548`. | MET | `9a146f6d70` is a two-parent merge on main's history; `3a76665489` is an ancestor of its second parent and of `HEAD` (`git merge-base --is-ancestor`). | history itself |
| 2 | `Appraiser` type with `NewAppraiser` and `PutReferenceValues`. | MET | `pkg/attestation/appraisal/verifier.go:334`, `:392`, `:589` | `TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues` `verifier_test.go:125`; `TestVerifier_RecordsListGetDeleteAndTenancy` `verifier_test.go:580` |
| 3 | `AppraiseQuote`. | MET | `verifier.go:767` | `TestVerifier_AppraiseQuoteBoundsPCRSet` `verifier_test.go:520`; `TestVerifier_WrongNonceIsForged` `verifier_test.go:269` |
| 4 | `AppraiseHost`. | MET | `host.go:155` | `TestAppraiser_AppraiseHost` `host_test.go:170` |
| 5 | `AppraiseContainer`. | MET | `container.go:74` | `TestAppraiser_AppraiseContainer` `container_test.go:410` |
| 6 | Tenant-scoped endorsement and reference-values store `NewStore`. | MET | `store.go:87` | `TestNewStore` `store_test.go:113`; `TestStore_TenantIsolation` `store_test.go:260` |
| 7 | `XKMSService` serves it (`SetAttestationAppraiser`). | MET | `pkg/xkms/servicer_attestation.go:33` | `TestXKMSService_AttestationVerifier_Lifecycle` `pkg/xkms/servicer_attestation_test.go:93`; `..._TenantIsolation` `:133` |
| 8 | `sdk/go` re-exports it (`NewAttestationAppraiser`, `NewAttestationAppraisalStore`), every exported symbol aliased (plan). | MET | `sdk/go/attestation_appraisal.go:48`, `:80` | `TestAttestationAppraiser_BuiltFromTheSDK` `sdk/go/attestation_appraisal_test.go:28`; `TestAttestationAppraisalExportsAreReexported` `sdk/go/attestation_appraisal_exports_test.go:60` (passes with #2809's measurement-log, launch-approval and results aliases) |
| 9 | Architecture doc records the move and the downstream re-export. | MET | `docs/attestation-verifier/architecture.md:333-337` | doc |
| 10 | A tagged go-quicbaas release re-exports the moved code ("the row ships when a tagged go-quicbaas re-exports the moved code"). | UNMET | go-quicbaas v0.16.1-alpha requires go-xkms v0.49.0-alpha, which holds no `pkg/attestation/appraisal` (`architecture.md:335-337`). | none possible here: the work and the tag are in the go-quicbaas repository, which a go-xkms lane does not edit (no cross-repo changes). |

## Stale citations in the row text (not edited: the lane may touch only the status cell)

- `verifier.go:278`, `:313`, `:510` and `:688` are now `:334`, `:392`, `:589` and `:767`.
- `host.go:146` is now `host.go:155` (`AppraiseHost`).
- `sdk/go/attestation_appraisal.go:47`, `:71` are now `:48`, `:80`.
- `store.go:84` is now `store.go:87` (`NewStore`).
- `architecture.md:319` / `:320` are now `docs/attestation-verifier/architecture.md:333-337`.

Merged slices: #2694 (`sdk/go` re-exports every appraisal symbol, item 8).

## Outcome

Items 1-9 are MET on main. Item 10 is UNMET and cannot be met from this
repository, so the row stays `in progress`.
