# Row gpu-evidence (#2835): acceptance

Row text (docs/SPEC.md:180): An evidence format for confidential GPU
attestation reports, verified against the GPU vendor root and bound to the
confidential VM's report. Acceptance: a recorded GPU report bound to a VM
report verifies and yields `gpu-confidential` claims; an unbound report is
refused.

A bound report whose VM report the caller's VM report verifier
(`Options.VerifyVMReport`) verifies yields `gpu-confidential` claims
(`ClaimsProfile`, `VMReportVerified` true); without one it yields
`gpu-measured` claims (`ProfileGPUMeasured`, `VMReportVerified` false). A
report recorded from an NVIDIA H100, under NVIDIA's Device Identity CA root,
verifies and yields `gpu-confidential` claims when it is bound to an SNP
report that `pkg/attestation/vmevidence`'s `Verifier` verifies (item 4).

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
| 3 | The report is bound to the confidential VM's report | MET | `vmReportData` `verify.go` (SNP report REPORT_DATA at 0x50, version-4 TD quote REPORTDATA at 568), nonce compare in `Verify` `gpu.go`; the VM report's signature and platform are checked by the caller's `Options.VerifyVMReport` (a refusal is `ErrVMReport` wrapping its cause); tests `TestVerifyRefusesUnusableVMReport` (unknown format, short SNP report, short TD quote, quote v5, non-TDX TEE type), `TestVerify_RefusesVMReportVerifierFailure`, `TestVerify_RefusesUnboundReportWithVerifiedVMReport` (the VM verifier is never asked about an unbound report) |
| 4 | A recorded GPU report bound to a VM report verifies and yields `gpu-confidential` claims | PARTLY MET | `Verify` `gpu.go` returns `Claims` with `Profile` `gpu-confidential`, `VMReportVerified` true and each block `Class` `measured` when `Options.VerifyVMReport` verifies the VM report; test `TestVerify_RecordedH100ReportBoundToVMReportYieldsConfidentialClaims` `pkg/attestation/gpu/recorded_test.go` over a report recorded from an NVIDIA H100 (`testdata/nvidia-h100-report.hex`, its GPU chain `testdata/nvidia-h100-chain.pem`, the NVIDIA Device Identity CA root `testdata/nvidia-device-root.pem`, from NVIDIA nvtrust, Apache-2.0, `testdata/README.md`) bound to an SNP report and a TD quote carrying its nonce: 64 measurements, the GH100 GSP FMC leaf (in that test the VM reports are unsigned, built at test time, and `Options.VerifyVMReport` accepts either one: it shows nonce matching and profile selection, not VM report authenticity); `TestVerify_RefusesRecordedH100ReportOutsideVendorRoot` (another root, leaf alone, changed signed byte); also the test-time reports of `TestVerify_VerifiedVMReportYieldsConfidentialClaims`; without a VM verifier `gpu-measured` (`TestVerifyBoundReportYieldsGPUMeasuredClaims`, `TestVerify_RawVMReportYieldsNoConfidentialProfile`). The VM report is authenticated: `TestVerify_RecordedH100ReportBoundToSignedSNPReportYieldsConfidentialClaims` `pkg/attestation/gpu/signed_vm_test.go` binds the recorded H100 report to an SNP report signed by a VCEK under an AMD ARK and ASK, and `Options.VerifyVMReport` is `vmevidence.Verifier.Verify` (signature, chain to a vm-vendor root of the trust-root store, nonce); `TestVerify_RefusesRecordedH100ReportBoundToUnverifiableSNPReport` (root the store lacks, no vm-vendor root, a signed byte changed, another VCEK) refuses with `ErrVMReport`, so the test fails if the VM report goes unchecked. Missing: that SNP report is generated at test time under a test-only AMD ARK/ASK/VCEK, not recorded from a real platform or taken from AMD's or Intel's published samples, so the real verifier is not shown accepting a genuine VM report bound to the recorded GPU report |
| 5 | An unbound report is refused | MET | `ErrUnbound` `gpu.go:134`; test `TestVerifyRefusesUnboundReport` `gpu_test.go:218` (SNP report and TD quote with another nonce); `TestVerify_RefusesRecordedH100ReportUnbound` `recorded_test.go` (the recorded H100 report, a VM report with another nonce; the VM verifier is never asked) |

## Open

- Item 4 is PARTLY MET; items 1, 2, 3 and 5 are MET. No public recording
  carries a GPU report together with the VM report of the same
  confidential VM, and a vendor sample SNP report or TD quote cannot
  carry the recorded GPU nonce (its REPORT_DATA is signed). Item 4's SNP
  report is signed at test time, under a test-only AMD chain, around the
  recorded nonce, and verified by `vmevidence.Verifier`. Item 4 is met
  when a recording pairs an H100 report with the SNP report or TD quote
  of the same confidential VM, under AMD's or Intel's real roots.
- Out of the row's text, noted only: the caller wires
  `Options.VerifyVMReport` (for example to `vmevidence.Verifier`, which
  verifies SNP reports and TD quotes); the row's code does not choose one. The vendor's opaque data is returned signed but uninterpreted.
- The measurement hash is inferred from the GPU leaf key's curve
  (`verifySignature` `verify.go`), not yet taken from the BaseHashAlgo the
  requester and GPU negotiated in SPDM NEGOTIATE_ALGORITHMS.
