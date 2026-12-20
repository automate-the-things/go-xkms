# Hardware-root endorsement

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Some devices hold an attestation key with no manufacturer certificate, for example a firmware TPM whose endorsement key is created on the device. endorse-01 can certify such a key only when the device's hardware root of trust vouches for it. This row makes that evidence a registered format: the vendor trust anchor is data in the root store, the format's verifier is one implementation behind the Verifier's format interface, and the protocol does not change per platform. Today the format tables are fixed in code (`evidenceVerifiers` in `pkg/acme/challenges/device-attest-01` for `tpm` and `dice`; the endorsement kinds in `pkg/attestation/appraisal`) and no format is selected by a build tag; this row replaces them with the registry. The hardware classes of the evidence and key-release protocol ([engineering.md](../attested-key-release/engineering.md)) are entries of the same registry.

## Acceptance

endorse-01 certifies a device's attestation key (for example a firmware-TPM EK that has no manufacturer certificate) only after it verifies evidence from the device's hardware root of trust over its own nonce, against a vendor trust anchor held as data in the purpose-classified root store, with the key and the evidence presented in one session and matched to the factory record. The evidence format is a registered verifier format behind the same Verifier interface the TPM, DICE, SEV-SNP and TDX formats use, so a new hardware platform is a new format implementation plus its trust anchor and reference values, with no protocol or core change. The format registry replaces the fixed dispatch tables (`evidenceVerifiers` in `pkg/acme/challenges/device-attest-01`, the endorsement kinds of `pkg/attestation/appraisal`); the registry, not a build tag, decides what a build accepts, and a build without a given format refuses that class with a typed error naming it. The first format is the EdgeLock enclave of the i.MX 95 reference board. Acceptance: a conformance test every format passes (nonce binding, anchor validation, replay rejection, wrong-device rejection). Seam: trusted-imx95 `device-lifecycle` for the first format.
