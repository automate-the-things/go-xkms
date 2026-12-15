# Row gpu-evidence (#2835): acceptance

Row text (docs/SPEC.md:162): An evidence format for confidential GPU
attestation reports, verified against the GPU vendor root and bound to the
confidential VM's report. Acceptance: a recorded GPU report bound to a VM
report verifies and yields `gpu-confidential` claims; an unbound report is
refused.

That is the row's target, not what this branch produces: a bound report
verifies today with `gpu-measured` claims (`ProfileGPUMeasured`,
`VMReportVerified` false), and `gpu-confidential` waits on a verifier of the
VM report (items 3 and 4).

Main at d4d4ea932 carried no GPU evidence code (no `gpu-confidential`, no
SPDM measurement parser, no GPU vendor root handling) and no verifier of SNP
reports or TD quotes; every item below was UNMET on main and is met, where
MET, by `pkg/attestation/gpu` on this branch.

The format (`pkg/attestation/gpu/doc.go`): an SPDM 1.1 (DMTF DSP0274)
GET_MEASUREMENTS request with a signature requested, the GPU's signed
MEASUREMENTS response and the GPU's certificate chain, leaf first. The
binding: the VM report's 64-byte report data begins with the 32-byte SPDM
requester nonce, which is what `pkg/enclaveprovider/confidentialvm`
`Attest` produces for a 32-byte nonce (zero-padded to 64).

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | An evidence format for confidential GPU attestation reports | MET | `FormatSPDMMeasurements` `pkg/attestation/gpu/gpu.go:26`, `Evidence` `gpu.go:45`; parser `parseExchange` `pkg/attestation/gpu/verify.go:82`, `parseRecord` `verify.go:132`; tests `TestVerifyRefusesMalformedReport` `pkg/attestation/gpu/gpu_test.go:297` (wrong length, version, code, no signature asked, block count, record length, non-DMTF block, truncated signature, bad certificate) |
| 2 | The report is verified against the GPU vendor root | MET | `verifyChain` `verify.go:169` (chain to `Options.Roots`, at `CurrentTime`), `verifySignature` `verify.go:201` (leaf ECDSA over request and unsigned response); tests `TestVerifyRefusesBrokenChain` `gpu_test.go:232` (another root, no roots, missing intermediate, no chain, expired), `TestVerifyRefusesForgedReport` `gpu_test.go:260` (changed measurement, changed request nonce, another key) |
| 3 | The report is bound to the confidential VM's report | PARTLY MET | `vmReportData` `verify.go:235` (SNP report REPORT_DATA at 0x50, version-4 TD quote REPORTDATA at 568), nonce compare `gpu.go:134`; test `TestVerifyRefusesUnusableVMReport` `gpu_test.go:336` (unknown format, short SNP report, short TD quote, quote v5, non-TDX TEE type). UNMET: the VM report itself is unverified (its signature and chain are not checked), so a bound report yields `Claims` with `Profile` `gpu-measured` (`ProfileGPUMeasured`) and `VMReportVerified` false, never `gpu-confidential` |
| 4 | A recorded GPU report bound to a VM report verifies and yields `gpu-confidential` claims | PARTLY MET | `Verify` `gpu.go:118` verifies a bound report and returns `Claims` with `Profile` `gpu-measured` (`ProfileGPUMeasured`), `VMReportVerified` false and each block `Class` `measured` (`verify.go:152`); test `TestVerifyBoundReportYieldsGPUMeasuredClaims` `gpu_test.go:184` over an SNP report and a TD quote. UNMET: no `gpu-confidential` claims are produced until a verifier of the VM report exists (item 3); the report is made at test time (vendor root, intermediate and GPU leaf on P-384); no report recorded from GPU hardware, under the real vendor root, is committed, so conformance to a vendor's actual report layout and certificate profile is unproven |
| 5 | An unbound report is refused | MET | `ErrUnbound` `gpu.go:134`; test `TestVerifyRefusesUnboundReport` `gpu_test.go:218` (SNP report and TD quote with another nonce) |

## Open

- Item 4: a hardware-recorded GPU report with its VM report and the GPU
  vendor's root certificate, committed as a test vector (or fetched at test
  time), and `Verify` passing on it. Needs a confidential VM with a
  confidential GPU to record from.
- Out of the row's text, noted only: the VM report's own signature is not
  verified here (no SNP report or TD quote verifier exists on main); the
  vendor's opaque data is returned signed but uninterpreted.
- The measurement hash is inferred from the GPU leaf key's curve
  (`verifySignature` `verify.go`), not yet taken from the BaseHashAlgo the
  requester and GPU negotiated in SPDM NEGOTIATE_ALGORITHMS.
