# Attested key release

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

Key release on evidence is the one service that hands a tenant key or secret to a remote attester. A release policy names the platform class, the signed reference values, the launch measurement that must be in the caller's evidence log and, optionally, that the log holds no policy exception since boot. The Verifier appraises the caller's fresh evidence against that policy, and the key leaves go-xkms only wrapped to a key bound in that evidence. go-quicbaas consumes it for unit secrets and volume keys; image-key-wrap and the confidential-node recovery path use it too. It does not seal keys locally to PCRs or to a guest measurement: tpm-policies and confidential-vm-provider do that, and a locally sealed key is a node-local cache, never the only copy.

## Acceptance

A key or secret whose key policy (`pkg/keypolicy`) carries a release condition (platform classes, named reference values, launch measurements that must be in the node's measurement log, no policy exception in that log, a maximum evidence age) is returned by `ReleaseKey` only to a caller whose fresh evidence the Verifier appraises as meeting it. The key is wrapped to a public key that evidence binds, and the caller unwraps it directly into a go-enclave handle, never into a heap buffer. A caller whose evidence does not meet the condition gets a typed refusal and no key material. Every release and refusal is an audit record naming the attestation result. The condition is a field of the key policy, not a second policy store; the verbs are served on every transport and need no Kubernetes code. The protocol is [attested-key-release/engineering.md](engineering.md). Seams: consumes `attestation-verifier` and `confidential-vm-appraisal`; provides go-qrdb's barrier key provider for tenant and database barriers (the node key a key reference names is released only on appraisal) and go-quicbaas (unit secrets, volume keys, image layer keys).
