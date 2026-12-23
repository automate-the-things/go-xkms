# Kubernetes PKI

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant that runs the Kubernetes API on the trusted platform gets its cluster's certificates from `TrustedCA`: a per-cluster intermediate under the tenant CA, a front-proxy CA, a client profile that carries the Kubernetes user and groups with the tenant kept in OU[0], and a serving profile. Every certificate renews through ACME ARI, and no CA key leaves go-xkms. go-trusted-platform consumes it, through go-quicbaas, for its Kubernetes cluster lifecycle. It is compiled only under the shared build tag `kubernetes`, off by default, so a build without it carries no Kubernetes surface.

## Acceptance

Behind the `kubernetes` build tag, off by default in go-xkms. Per tenant cluster, `TrustedCA` issues a cluster intermediate and a front-proxy CA under the tenant CA, each confined to the `kubernetes-client` and `kubernetes-serving` profiles instead of name constraints. `kubernetes-client` takes the user and its groups from the issuer, never the CSR, and writes them as CN and a multi-valued O with the tenant in OU[0] and no SAN; `kubernetes-serving` takes DNS and IP names from the issuer and asserts server authentication. Key types follow each profile's key policy. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA` on `P-256`. Both are ACME order profiles and renew through ARI. A group in the reserved set (`system:masters`) needs its own permission. Acceptance: an unmodified API server authenticates a client certificate as the user and groups named, and a CSR that names its own groups is refused.

## Planned, and what is on main

The feature is planned: the Acceptance section above is the target. On main today, a tenant's CA keys live in a key backend, so a tenant CA still signs after a restart.

Not built yet: the cluster intermediate and front-proxy CA, the `kubernetes-client` and `kubernetes-serving` profiles, their ACME orders, the reserved-group permission and the acceptance test.
