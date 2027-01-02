# Kubernetes token signer

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant's Kubernetes API server signs service-account tokens through the upstream external service-account signer interface, stable from Kubernetes 1.36, and this adapter performs the signature with a tenant key held in go-xkms, in hardware where the backend provides it. The public keys are served for verification, and a key rotation keeps every token signed before it verifiable until it expires. No private signing key is written to a node. It is compiled only under the shared build tag `kubernetes`, off by default.

## Acceptance

Behind the `kubernetes` build tag, a separate binary. It serves the API server's external service-account signer interface (`ExternalJWTSigner`) on a Unix socket: `Sign` returns the header and signature for the claims the API server supplies, signed in place by the cluster's tenant signing key with key identifier `<key>/<version>`; `FetchKeys` returns every enabled version's public key; `Metadata` returns the maximum token lifetime. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA-SHA256`, carried as the token header's algorithm. A rotation adds a version, and tokens signed by the previous one verify until it is disabled. No private key file exists on a node. The lowest supported Kubernetes minor is 1.36, the first whose external signer is stable. The public-key set of a named key and its versions is derived in `signing`, outside the tag. Acceptance: an unmodified API server issues a projected token that an OIDC verifier accepts against the published keys, before and after a rotation.

## Planned, and what is on main

The feature is planned: the Acceptance section above is the target. On main today:

- `pkg/signing` `KeySet` derives the public-key set of a named key and its enabled versions, outside the build tag.
- `pkg/kubernetes/tokensigner` (tag `kubernetes`) implements `Sign`, `FetchKeys` and `Metadata`.
  - `Sign` checks the key's algorithm against the operator and tenant policies before it signs. It refuses a signature that does not verify under the published key.
  - `FetchKeys` leaves out an enabled version whose algorithm those policies no longer let anyone verify.
  - A disabled key signs nothing, but its enabled versions stay published, so tokens it already signed still verify.

Not built yet: the separate binary that serves the Unix socket, and the acceptance test against an unmodified API server.

## Documents

- [user.md](user.md): build, configure and run `xkms-kubernetes-signer`, the key's policy, the API server's flags, rotation and the signing rate.

## Tests

The acceptance test `TestTokenSigner_APIServerAcceptance` (`test/integration/kubernetes/signer_test.go`, `make integration-test-kubernetes`) runs the signer binary against xkmsd over mutual TLS as the only token signer of a stock API server of each supported minor: an OIDC verifier accepts a projected token against the published keys, accepts it and a new one after a rotation, and refuses it once the old version is disabled. One run signs with a key in SoftHSM. `TestTokenSigner_SoftHSMRate`, in the same file, logs the signing rate the user guide states and needs no API server.
