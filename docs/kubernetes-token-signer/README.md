# Kubernetes token signer

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant's Kubernetes API server signs service-account tokens through the upstream external service-account signer interface, stable from Kubernetes 1.36, and this adapter performs the signature with a tenant key held in go-xkms, in hardware where the backend provides it. The public keys are served for verification, and a key rotation keeps every token signed before it verifiable until it expires. No private signing key is written to a node. It is compiled only under the shared build tag `kubernetes`, off by default.

## Acceptance

Behind the `kubernetes` build tag, a separate binary. It serves the API server's external service-account signer interface (`ExternalJWTSigner`) on a Unix socket: `Sign` returns the header and signature for the claims the API server supplies, signed in place by the cluster's tenant signing key with key identifier `<key>/<version>`; `FetchKeys` returns every enabled version's public key; `Metadata` returns the maximum token lifetime. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA-SHA256`, carried as the token header's algorithm. A rotation adds a version, and tokens signed by the previous one verify until it is disabled. No private key file exists on a node. The lowest supported Kubernetes minor is 1.36, the first whose external signer is stable. The public-key set of a named key and its versions is derived in `signing`, outside the tag. Acceptance: an unmodified API server issues a projected token that an OIDC verifier accepts against the published keys, before and after a rotation.
