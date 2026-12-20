# Acceptance: verifier-appraisal-seam (#2625)

Row: `docs/SPEC.md:153`, judged against main at `3c0845996`, merged into this
branch. Main `e24fd9111..7122f3408` brought #2809 (verifier-consolidation
slice 1: signed results, the measurement log and launch approval), which moved
`pkg/attestation/appraisal/verifier.go` and `host.go` and grew
`sdk/go/attestation_appraisal.go`; their citations below and in
`docs/attestation-verifier/` are refreshed to it. The items are the clauses of
the row text. Issue #2625 quotes the same row text and carries no checklist;
its one other demand, the row plan in `docs/plans/2625.md`, is on this branch.
Line numbers are 1-based. Code citations hold both at `3c0845996` and at
this branch's head, which changes no cited code file. Citations of
`docs/attestation-verifier/architecture.md` are to this branch's head, which
rewrites its appraisal section; where the line differs at `3c0845996`, that
line is given too. Merged slices: #2694 (`sdk/go` re-exports every
appraisal symbol, item 8).

| # | Item (row clause) | Status | Evidence (code) | Evidence (test) |
|---|---|---|---|---|
| 1 | The go-quicbaas appraisal code and reference-values store live in go-xkms `pkg/attestation/appraisal`, moved with their history: the lineage enters at merge `9a146f6d7`. | MET | `pkg/attestation/appraisal/verifier.go:334`, `store.go:87`; `docs/attestation-verifier/architecture.md:333-342` (this branch; at `3c0845996`, `:333-337` names no lineage commit). `9a146f6d70` is a two-parent merge on main's history; each moved file's start commit is an ancestor of its second parent and of `HEAD` (`git merge-base --is-ancestor`): `verifier.go` `3a7666548`, `container.go` `ff9f87846`, `host.go` `39847dfeb`; `store.go` was written here for the move (`e0953c105`). | `TestArchitectureAppraisalCitationsResolve` checks the merge and each file's start commit as `architecture.md` states them; items 2-7 |
| 1b | The row text's "oldest carried-over appraisal commit `3a7666548`". | UNRESOLVED | Verified per file, and only per file: `verifier.go`'s carried-over history starts at `3a7666548`, `container.go`'s at `ff9f87846`, `host.go`'s at `39847dfeb` (each an ancestor of `9a146f6d7`'s second parent, `git merge-base --is-ancestor`); `store.go` was written here for the move (`e0953c105`). This document names no oldest carried-over commit: the row text is the owner's, and this branch neither edits it nor declares a commit other than the one it names. | none: whether the row keeps `3a7666548` or names each file's start commit is the owner's to decide |
| 2 | `Appraiser` type with `NewAppraiser` and `PutReferenceValues`. | MET | `pkg/attestation/appraisal/verifier.go:334`, `:392`, `:589` | `TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues` `verifier_test.go:125`; `TestVerifier_RefusesTrustOnFirstUse` `verifier_test.go:233`; `TestVerifier_RecordsListGetDeleteAndTenancy` `verifier_test.go:580` |
| 3 | `AppraiseQuote`. | MET | `verifier.go:767` | `TestVerifier_AppraiseQuoteBoundsPCRSet` `verifier_test.go:520`; `TestVerifier_WrongNonceIsForged` `verifier_test.go:269` |
| 4 | `AppraiseHost`. | MET | `host.go:155` | `TestAppraiser_AppraiseHost` `host_test.go:170` |
| 5 | `AppraiseContainer`. | MET | `container.go:74` | `TestAppraiser_AppraiseContainer` `container_test.go:410` |
| 6 | Tenant-scoped endorsement and reference-values store `NewStore`. | MET | `store.go:87` | `TestNewStore` `store_test.go:113`; `TestStore_TenantIsolation` `store_test.go:260`; `TestVerifier_RecordsListGetDeleteAndTenancy` `verifier_test.go:580` |
| 7 | `XKMSService` serves it (`SetAttestationAppraiser`). | MET | `pkg/xkms/servicer_attestation.go:33` | `TestXKMSService_AttestationVerifier_Lifecycle` `pkg/xkms/servicer_attestation_test.go:93`; `TestXKMSService_AttestationVerifier_TenantIsolation` `:133` |
| 8 | `sdk/go` re-exports it (`NewAttestationAppraiser`, `NewAttestationAppraisalStore`), every exported symbol aliased (plan). | MET | `sdk/go/attestation_appraisal.go:48`, `:80` | `TestAttestationAppraiser_BuiltFromTheSDK` `sdk/go/attestation_appraisal_test.go:28`; `TestAttestationAppraisalExportsAreReexported` `sdk/go/attestation_appraisal_exports_test.go:60` (passes with #2809's measurement-log, launch-approval and results aliases) |
| 9 | Architecture doc records the move and the downstream re-export. | MET | `docs/attestation-verifier/architecture.md:333-342` (this branch; at `3c0845996`, `:333-337` records the move and the re-export but not the lineage) | `TestArchitectureAppraisalCitationsResolve` (`pkg/attestation/appraisal/architecture_citations_test.go`), which also checks the six Transports citations and fails on any line citation in the section it does not expect |
| 10 | A tagged go-quicbaas release re-exports the moved code ("the row ships when a tagged go-quicbaas re-exports the moved code"). | UNMET | go-quicbaas v0.16.1-alpha requires go-xkms v0.49.0-alpha, which holds no `pkg/attestation/appraisal` (`architecture.md:340-342` on this branch; `:335-337` at `3c0845996`). | none possible here: the work and the tag are in the go-quicbaas repository, which a go-xkms lane does not edit (no cross-repo changes). |

## Outcome

Items 1-9 are MET on main; this branch adds no product code. Item 1b is
UNRESOLVED: the row text names `3a7666548` as the oldest carried-over
appraisal commit; this document records only the verified start commit of
each moved file (`verifier.go` `3a7666548`, `container.go` `ff9f87846`,
`host.go` `39847dfeb`) and leaves the row's wording to the owner. Item 10 is a release of
the go-quicbaas repository, which cannot be made from this repository. The
row stays `in progress`.

## Stale citations in the row text (not edited: the lane may touch only the status cell)

- `verifier.go:278`, `:313`, `:510` and `:688` are now `:334`, `:392`, `:589` and `:767`.
- `host.go:146` is now `host.go:155` (`AppraiseHost`).
- `sdk/go/attestation_appraisal.go:47`, `:71` are now `:48`, `:80`.
- `store.go:84` is now `store.go:87` (`NewStore`).
- `architecture.md:319` / `:320` no longer describe the move; the paragraph
  is now `docs/attestation-verifier/architecture.md:333-342`, and names the
  lineage commits.
- "oldest carried-over appraisal commit `3a7666548`" is the start commit
  of the Appraiser's (`verifier.go`) carried-over history; `container.go`'s
  starts at `ff9f87846` and `host.go`'s at `39847dfeb`. `store.go` was written in
  go-xkms for the move (`e0953c105`), not carried over.

## Architecture document

The appraisal section of `docs/attestation-verifier/architecture.md` cited
lines from before the move (`store.go:82`, `verifier.go:274`-`:528`,
`servicer_attestation.go:32`, `permissions.go:137`-`:147`) and did not name
the history the move carried. Its citations are refreshed to main and it
names the merge and the commit each moved file's history starts from.
`TestArchitectureAppraisalCitationsResolve`
(`pkg/attestation/appraisal/architecture_citations_test.go`) parses each cited
file and fails when a citation stops naming the line that declares its symbol,
or when the section carries a line citation the test does not check.
