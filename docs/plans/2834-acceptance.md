# Row cca-evidence (#2834): acceptance

Row text: docs/SPEC.md:179. Issue #2834 could not be read from the lane
(no forge credentials in the container); the items below come from the
row text only. Any checklist the issue adds beyond the row text is not
covered here.

Main (d4d4ea932b) had no CCA code: every item below is met by this
branch, in the new package `pkg/attestation/cca`.

| # | Item (clause of the row) | Status | Evidence |
|---|---|---|---|
| 1 | An evidence format for Arm CCA realm tokens: the tag-399 collection of a platform token and a realm token is parsed | MET (branch) | `pkg/attestation/cca/cca.go:274` (`parseCollection`), `:209` (`Verify`); test `pkg/attestation/cca/cca_test.go:371` (`TestVerifyRefusesMalformed`: empty, not CBOR, no tag 399, truncated, trailing data) |
| 2 | The platform token is verified against the vendor root (CPAK certificate to a vendor root, platform token signed by the CPAK) | MET (branch) | `pkg/attestation/cca/cca.go:304` (`verifyPlatformChain`), `:330` (`verifySign1`); test `pkg/attestation/cca/cca_test.go:289` (cases "CPAK certificate from another vendor root", "expired CPAK certificate", "platform token not signed by the CPAK") |
| 3 | The realm token is verified: its RAK is bound by the platform challenge and it is signed by the RAK | MET (branch) | `pkg/attestation/cca/cca.go:427` (`bindRealmKey`), `:330`; test `pkg/attestation/cca/cca_test.go:289` (cases "realm key not bound to the platform challenge", "realm token not signed by the RAK") |
| 4 | Realm measurements become claims carrying their class (measured, runtime, configured, identity) | MET (branch) | `pkg/attestation/cca/cca.go:448` (`buildEvidence`); test `pkg/attestation/cca/cca_test.go:252` (`TestVerifyClassifiesEveryClaim`) |
| 5a | Acceptance: a CCA token verifies and yields the realm measurement as `measured` | MET (branch) | `pkg/attestation/cca/cca.go:460`; test `pkg/attestation/cca/cca_test.go:228` (`TestVerifyYieldsRealmMeasurementAsMeasured`) |
| 5b | Acceptance: the tokens are *recorded* (captured from a CCA platform, with the vendor's CPAK chain) | MET (branch) | `pkg/attestation/cca/testdata/tf-rmm/cca_token.cbor`, recorded from TF-RMM (provenance and digests in `testdata/tf-rmm/README.md`), in the `http://arm.com/CCA-SSD/1.0.0` platform profile, which `Verify` now takes with its realm token (no profile claim, raw P-384 RAK; `ProfilePlatformSSD`, `parseRealmKey`). A CCA token carries no CPAK certificate, so the test endorses the recorded public CPAK from a vendor root generated at test time. Tests `pkg/attestation/cca/cca_recorded_test.go` (`TestVerifyRecordedTokenYieldsRealmMeasurementAsMeasured`: realm initial measurement `measured`; `TestVerifyRecordedTokenRefusesBrokenChain`: other vendor root, expired CPAK, CPAK not the signer, altered platform payload, altered realm signature); `pkg/attestation/cca/cca_test.go` (`TestVerifyRefusesMismatchedProfiles`). |
| 6 | Acceptance: a token with a broken chain is refused | MET (branch) | typed errors `pkg/attestation/cca/errors.go` (`ErrPlatformChain`, `ErrSignature`, `ErrRealmBinding`); test `pkg/attestation/cca/cca_test.go:289` (`TestVerifyRefusesBrokenChain`, every link of root -> CPAK -> platform token -> RAK -> realm token), and on the recorded token `TestVerifyRecordedTokenRefusesBrokenChain` |

Every item is met. The row's status in docs/SPEC.md moves to `shipped` in the row's PR (docs/SPEC.md is a protected path for the lane).
