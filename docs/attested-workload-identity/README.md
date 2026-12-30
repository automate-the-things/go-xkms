# Attested workload identity

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

The workload identity of a unit instance, the x509-SVID `spiffe://<tenant>/svc/<name>.<namespace>` that workload-identity defines, is issued to the node agent for one instance only when the node's current attestation result is affirming, the instance's log value is a proven and listed entry of that result's measurement log, and the tenant's signed set names the service. The certificate carries a reference to the attestation result, lives 1 hour by default and at most 24 hours, and each renewal re-appraises. go-quicbaas requests it at unit start. It does not change the SPIFFE ID grammar.

## What is built

The issuance condition is a library, `pkg/workloadidentity` (`Gate.Decide`). No issuing path calls it yet: ACME `x509-svid` orders and `SignCSR` with kind `svc` issue under the rules of [workload-identity](../workload-identity/engineering.md), and there is no tenant setting for the condition. The acceptance below is the target.

## Acceptance

An `x509-svid` order, or `SignCSR` with kind `svc`, for a unit instance is finalized only when the requesting node's current attestation result is affirming, its evidence is no older than half of the lifetime asked for, and its measurement log holds that instance's log value as a proven and listed entry whose signed set belongs to the tenant and names the service. The certificate carries the result's identifier in the `tp-attestationEvidence` extension, lives 1 hour by default and at most 24 hours, and every renewal re-appraises. A tenant that requires the condition gets a refusal, never a certificate on the account binding alone. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: an `ECDSA` key on `P-256`. A native unit and a Kubernetes Pod of one service get the same identity at the same path: [attested-workload-identity/engineering.md](engineering.md). Builds on `workload-identity`. Seams: consumes `attestation-verifier`; provides go-quicbaas `unit-identity`.
