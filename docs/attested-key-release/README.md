# Attested key release

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Key release on evidence is the one service that hands a tenant key or secret to a remote attester. A release policy names the platform class, the signed reference values, the launch measurement that must be in the caller's evidence log and, optionally, that the log holds no policy exception since boot. The Verifier appraises the caller's fresh evidence against that policy, and the key leaves go-xkms only wrapped to a key bound in that evidence. go-quicbaas consumes it for unit secrets and volume keys; image-key-wrap and the confidential-node recovery path use it too. It does not seal keys locally to PCRs or to a guest measurement: tpm-policies and confidential-vm-provider do that, and a locally sealed key is a node-local cache, never the only copy.

## Acceptance

A key or secret with a release policy is returned only to a caller whose fresh evidence the Verifier appraises as matching that policy: platform class, signed reference values, a named launch measurement in the evidence log and, when the policy says so, no policy exception in that log. The key is wrapped to a key bound in that evidence, and every release and refusal is audited with the attestation result it used. Seam: provides go-quicbaas unit secrets and volume keys.
