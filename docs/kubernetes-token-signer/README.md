# Kubernetes token signer

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant's Kubernetes API server signs service-account tokens through its external signer interface, and this adapter performs the signature with a tenant key held in go-xkms, in hardware where the backend provides it. The public keys are served for verification, and a key rotation keeps every token signed before it verifiable until it expires. No private signing key is written to a node. It is compiled only under the shared build tag `kubernetes`, off by default.

## Acceptance

Kubernetes service-account tokens are signed by a tenant key in go-xkms through the API server's external signer interface, the public keys are served for verification, a rotation loses no valid token, and no private key file exists on a node. Compiled only under the shared build tag `kubernetes`, off by default in go-xkms.
