# Confidential VM appraisal

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

go-xkms is the Verifier for confidential virtual machines as it is for TPM nodes. It appraises an SEV-SNP attestation report and a TDX quote against the vendor endorsement chain in the trust-roots store, the launch measurement against the tenant's signed reference values, a minimum TCB level, and a fresh nonce. A vTPM quote from such a guest is accepted only when the hardware report binds that vTPM. go-trusted-platform's confidential nodes are appraised through it; the guest-side attester and key protector stay in confidential-vm-provider.

## Acceptance

The Verifier appraises an AMD SEV-SNP report and an Intel TDX quote: the vendor chain as endorsement, the launch measurement against signed reference values, a TCB floor, and nonce freshness. A vTPM quote from such a guest counts only when the report binds it. Seam: the verifier side of go-trusted-platform's confidential nodes; confidential-vm-provider is the guest side.
