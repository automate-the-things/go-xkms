# Acceptance: verifier-appraisal-seam (#2625)

Row: `docs/SPEC.md:149`, judged against main at `641922fa2`. One item per
clause of the row text. Issue #2625 could not be read from the lane (no forge
credentials), so its checklist is not itemised here; the row text is the
acceptance. Merged slices: #2694 (sdk/go re-exports every appraisal symbol).

| # | Item (row clause) | Status | Code | Test |
|---|---|---|---|---|
| 1 | The go-quicbaas appraisal code and reference-values store live in go-xkms `pkg/attestation/appraisal` | MET | `pkg/attestation/appraisal/verifier.go:278`, `store.go:87`; `docs/attestation-verifier/architecture.md:333` | items 2-6 |
| 2 | Moved with their history: the go-quicbaas lineage enters at merge `9a146f6d7`, oldest carried-over appraisal commit `3a7666548` | MET | both commits are ancestors of main (`git merge-base --is-ancestor`); `3a7666548` already carries `pkg/attestation/appraisal/` | git history (no code test) |
| 3 | The `Appraiser` with `NewAppraiser` and `PutReferenceValues` | MET | `pkg/attestation/appraisal/verifier.go:278`, `:313`, `:510` | `TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues` (`verifier_test.go:125`), `TestVerifier_RefusesTrustOnFirstUse` (`:233`) |
| 4 | `AppraiseQuote` | MET | `verifier.go:688` | `TestVerifier_AppraiseQuoteBoundsPCRSet` (`verifier_test.go:520`), `TestVerifier_WrongNonceIsForged` (`:269`) |
| 5 | `AppraiseHost` | MET | `pkg/attestation/appraisal/host.go:146` | `TestAppraiser_AppraiseHost` (`host_test.go:170`) |
| 6 | `AppraiseContainer` | MET | `pkg/attestation/appraisal/container.go:74` | `TestAppraiser_AppraiseContainer` (`container_test.go:410`) |
| 7 | The tenant-scoped endorsement and reference-values store `NewStore` | MET | `pkg/attestation/appraisal/store.go:87` | `TestNewStore` (`store_test.go:113`), `TestStore_TenantIsolation` (`:260`), `TestVerifier_RecordsListGetDeleteAndTenancy` (`verifier_test.go:580`) |
| 8 | `XKMSService` serves it (`SetAttestationAppraiser`) | MET | `pkg/xkms/servicer_attestation.go:33` | `TestXKMSService_AttestationVerifier_Lifecycle` (`pkg/xkms/servicer_attestation_test.go:93`), `TestXKMSService_AttestationVerifier_TenantIsolation` (`:133`) |
| 9 | `sdk/go` re-exports it (`NewAttestationAppraiser`, `NewAttestationAppraisalStore`) | MET | `sdk/go/attestation_appraisal.go:47`, `:71` | `TestAttestationAppraiser_BuiltFromTheSDK` (`sdk/go/attestation_appraisal_test.go:28`), `TestAttestationAppraisalExportsAreReexported` (`sdk/go/attestation_appraisal_exports_test.go:60`) |
| 10 | go-quicbaas re-exports them, in a tagged go-quicbaas release ("the row ships when a tagged go-quicbaas re-exports the moved code") | UNMET | outside go-xkms: go-quicbaas v0.16.1-alpha requires go-xkms v0.49.0-alpha, which holds no `pkg/attestation/appraisal` | none possible in this repository |

## Result

Items 1-9 are MET on main; this branch adds no code. Item 10 is a release
of the go-quicbaas repository, which a go-xkms lane cannot make, so the row
stays `in progress`.

## Stale citations in the row text (not edited: the lane may change only the status cell)

- `store.go:84` is now `store.go:87` (`NewStore`).
- `sdk/go/attestation_appraisal.go:47`, `:71` are current.
- `docs/attestation-verifier/architecture.md:319`, `:320` no longer describe
  the move; the paragraph is now `:333`-`:342`, and names the lineage commits.
- "oldest carried-over appraisal commit `3a7666548`" holds for the Appraiser
  (`verifier.go`); `container.go`'s carried-over history starts earlier, at
  `ff9f87846`, and `host.go`'s at `39847dfeb`. `store.go` was written in
  go-xkms for the move (`e0953c105`), not carried over.

## Architecture document

The appraisal section of `docs/attestation-verifier/architecture.md` cited
lines from before the move (`store.go:82`, `verifier.go:274`-`:528`,
`servicer_attestation.go:32`, `permissions.go:137`-`:147`) and did not name
the history the move carried. Its citations are refreshed to main and it
names the merge and the commit each moved file's history starts from.
`TestArchitectureAppraisalCitationsResolve`
(`pkg/attestation/appraisal/architecture_citations_test.go`) parses each cited
file and fails when a citation stops naming the line that declares its symbol.
- `docs/plans/2625.md:3` cites the row as `docs/SPEC.md:148`; it is `:149`.
