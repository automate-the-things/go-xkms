# Kubernetes PKI

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-16
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant that runs the Kubernetes API on the trusted platform gets its cluster's certificates from `TrustedCA`: a per-cluster intermediate under the tenant CA, a front-proxy CA, a client profile that carries the Kubernetes user and groups with the tenant kept in OU[0], and a serving profile. Every certificate renews through ACME ARI, and no CA key leaves go-xkms. go-trusted-platform consumes it, through go-quicbaas, for its Kubernetes cluster lifecycle. It is compiled only under the shared build tag `kubernetes`, off by default, so a build without it carries no Kubernetes surface.

## Acceptance

Behind the `kubernetes` build tag, off by default in go-xkms. Per tenant cluster, `TrustedCA` issues a cluster intermediate and a front-proxy CA under the tenant CA, each confined to the `kubernetes-client` and `kubernetes-serving` profiles instead of name constraints. `kubernetes-client` takes the user and its groups from the issuer, never the CSR, and writes them as CN and a multi-valued O with the tenant in OU[0] and no SAN; `kubernetes-serving` takes DNS and IP names from the issuer and asserts server authentication. Key types follow each profile's key policy. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA` on `P-256`. Both are ACME order profiles and renew through ARI. A group in the reserved set (`system:masters`) needs its own permission. Acceptance: an unmodified API server authenticates a client certificate as the user and groups named, and a CSR that names its own groups is refused.

## Trust boundaries

- **Tenant.** The API server's x509 authenticator reads only the subject CN (the user) and O (the groups); it never reads OU. OU[0] carries the tenant for go-xkms itself: `SignCSR` writes the caller's tenant there, `kubernetes-client` refuses an issuance without a tenant or with another tenant's OU[0], and revocation and audit key on it. Isolation between tenants at the API server comes from the per-cluster intermediate: a cluster's `--client-ca-file` and front-proxy CA name only its own cluster intermediate and front-proxy CA, never the tenant CA, the root or any CA that signs for another tenant. A cluster that trusted a CA signing for several tenants would accept any tenant's certificate for any user or group its RBAC grants.
- **Reserved identities.** A user or group in the `system:` or `kubeadm:` namespace (`system:masters`, `system:nodes`, `system:node:<name>`, `system:kube-controller-manager`, `system:kube-scheduler`, `kubeadm:cluster-admins`) needs `SignOptions.KubernetesReservedIdentity`, the issuer's own permission, on top of the permission to issue `kubernetes-client`. RBAC can grant any privilege to any name, so this set covers only the names privileged on every cluster or every kubeadm-built one. Which other users and groups a caller may name is the issuer's decision, made before it calls `SignCSR`.
- **Extensions.** The CSR contributes its key only: its extensions are never copied. An issuer-supplied extension that would replace the profile's key usage, extended key usage or basic constraints is refused, and so is a pre-encoded subject alternative name: `kubernetes-serving` names come only from the issuer's DNS names and IP addresses.
