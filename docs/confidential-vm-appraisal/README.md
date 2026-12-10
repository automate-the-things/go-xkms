# Confidential VM appraisal

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

go-xkms is the Verifier for confidential virtual machines as it is for TPM nodes. It appraises an SEV-SNP attestation report first and a TDX quote as a separate acceptance, against the vendor endorsement chain in the trust-roots store, the launch measurement against the tenant's signed reference values, a minimum TCB level, and a fresh nonce. A vTPM quote from such a guest is accepted only when the hardware report binds that vTPM. go-trusted-platform's confidential nodes are appraised through it; the guest-side attester and key protector stay in confidential-vm-provider.

## Acceptance

SEV-SNP and TDX are two evidence formats registered behind the Verifier's format interface, each a format implementation plus its trust anchors and reference values; a build without a format refuses that class with a typed error. The Verifier appraises an AMD SEV-SNP attestation report: the AMD chain to the report's VCEK or VLEK as endorsement, the report signature, the launch measurement against signed reference values (digest algorithms as the evidence states them, checked against policy per [crypto-agility/engineering.md](../crypto-agility/engineering.md)), the reported TCB against a floor so a rolled-back platform is refused, the guest policy with debug off, and the Verifier's nonce and the caller's bound key in the report data; host data is matched when the reference values name it. A vTPM quote from such a guest counts only when the report binds the vTPM's attestation key. Reference values carry launch measurements as named registers in the same signed CoRIM store, AMD and Intel roots are purpose-classified trust roots, collateral is cached per tenant and appraisal makes no network call, and the attestation result names the platform class and the TCB. Intel TDX is a separate acceptance of this row: the quote's chain and collateral (PCK chain, TCB info, quoting-enclave identity), and MRTD and the runtime registers against reference values. Seam: the verifier side of go-trusted-platform's confidential nodes (`sev-snp`, `tdx`); `confidential-vm-provider` is the guest side.
