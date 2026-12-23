# Hardware-root endorsement — Engineering Contract

> **Status: NORMATIVE** · Feature: `hardware-root-endorsement` · Repo: `go-xkms` · Last verified: 2026-12-23
> The detail behind the `hardware-root-endorsement` row of [SPEC.md](../SPEC.md); the scope is [README.md](README.md).

## hardware-root-endorsement

- A new hardware platform is a new format implementation plus its trust anchor and reference values, with no protocol or core change.
- The format registry replaces the fixed dispatch tables (`evidenceVerifiers` in `pkg/acme/challenges/device-attest-01`, the endorsement kinds of `pkg/attestation/appraisal`).
