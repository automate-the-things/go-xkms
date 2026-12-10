# Kubernetes PKI

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant that runs the Kubernetes API on the trusted platform gets its cluster's certificates from `TrustedCA`: a per-cluster intermediate under the tenant CA, a front-proxy CA, a client profile that carries the Kubernetes user and groups with the tenant kept in OU[0], and a serving profile. Every certificate renews through ACME ARI, and no CA key leaves go-xkms. go-trusted-platform consumes it, through go-quicbaas, for its Kubernetes cluster lifecycle. It is compiled only under the shared build tag `kubernetes`, off by default, so a build without it carries no Kubernetes surface.

## Acceptance

Per tenant Kubernetes cluster, `TrustedCA` issues an intermediate under the tenant CA and a front-proxy CA, a client profile carrying the Kubernetes user in CN and groups in O with the tenant in OU[0], and a serving profile; every certificate renews through ACME ARI. Compiled only under the shared build tag `kubernetes`, off by default in go-xkms.
