# Kubernetes PKI

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant that runs the Kubernetes API on the trusted platform gets its cluster's certificates from `TrustedCA`: a per-cluster intermediate under the tenant CA, a front-proxy CA, a client profile that carries the Kubernetes user and groups with the tenant kept in OU[0], and a serving profile. Every certificate renews through ACME ARI, and no CA key leaves go-xkms. go-trusted-platform consumes it, through go-quicbaas, for its Kubernetes cluster lifecycle. It is compiled only under the shared build tag `kubernetes`, off by default, so a build without it carries no Kubernetes surface.

## Acceptance

Behind the `kubernetes` build tag, off by default in go-xkms. Per tenant cluster, `TrustedCA` issues a cluster intermediate and a front-proxy CA under the tenant CA, each confined to the `kubernetes-client` and `kubernetes-serving` profiles instead of name constraints. `kubernetes-client` takes the user and its groups from the issuer, never the CSR, and writes them as CN and a multi-valued O with the tenant in OU[0] and no SAN; `kubernetes-serving` takes DNS and IP names from the issuer and asserts server authentication. Key types follow each profile's key policy. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA` on `P-256`. Both are ACME order profiles and renew through ARI. A group in the reserved set (`system:masters`) needs its own permission. Acceptance: an unmodified API server authenticates a client certificate as the user and groups named, and a CSR that names its own groups is refused.

## Planned, and what is on main

The feature is planned: the Acceptance section above is the target. On main today, `pkg/ca` built with the `kubernetes` tag has the two profiles with the checks of the sections above and below. `KubernetesClientSubject` encodes the subject of a client certificate for `SignOptions.RawSubject`.

| Profile | Keys | Default lifetime | Longest lifetime |
|---|---|---|---|
| `kubernetes-client` | ECDSA P-256 or P-384, or RSA of at least 2048 bits | 24 hours | 30 days; 24 hours for a reserved identity or under a front-proxy CA |
| `kubernetes-serving` | the same | 30 days | 90 days |

A Kubernetes CA issues through these two profiles only: any other profile under it is refused (`ErrKubernetesIssuer`), also in a build without the tag.

Not built yet: the ACME orders for the two profiles, an API, CLI or SDK call that issues through them, and the acceptance test against an unmodified API server.

## Trust boundaries

- **Tenant.** The API server's x509 authenticator reads only the subject CN (the user) and O (the groups); it never reads OU. OU[0] carries the tenant for go-xkms itself: `SignCSR` writes the caller's tenant there, replacing any OU the issuer named, so a certificate never carries another tenant's OU[0]; `kubernetes-client` refuses an issuance without a tenant, and revocation and audit key on OU[0]. Isolation between tenants at the API server comes from the per-cluster intermediate: a cluster's `--client-ca-file` and front-proxy CA name only its own cluster intermediate and front-proxy CA, never the tenant CA, the root or any CA that signs for another tenant. A cluster that trusted a CA signing for several tenants would accept any tenant's certificate for any user or group its RBAC grants.
- **Issuer.** Both profiles issue only under a Kubernetes CA of the issuing tenant, never under the CA's own key: the caller signs with that CA's key (`SignOptions.Signer`) under its certificate (`SignOptions.IssuerCert`). `IssuerCert` must be a CA allowed to sign certificates, hold the signer's key, name the issuing tenant as its one OU and carry exactly one role marker (below). It must also be a certificate the tenant's own root signed, be inside its validity, and be held active by the tenant's CA record. The profiles read the root and the record through a lookup the server sets (`SetKubernetesIssuerLookup`), never from the request; without the lookup, or when the record cannot be read, they refuse. A CA that another tenant's root or the shared CA signed is refused, even when it names the tenant. Anything else is refused (`ErrKubernetesIssuer`).
- **Serving names.** The operator must give each cluster its own serving CA (or its own cluster CA, when that one serves): two clusters never share a serving CA. go-xkms does not and cannot check this, because the in-cluster names (`kubernetes.default.svc`, the first service IP such as `10.96.0.1`) are the same in every cluster and go-xkms does not see which clusters trust which CA. `kubernetes-serving` therefore does not bind its DNS names and IP addresses to a cluster; each cluster's serving CA is the only issuer of that cluster's serving certificates, and the cluster's clients trust only it. A front-proxy CA never issues serving certificates; this one is enforced through the role marker.
- **Reserved identities.** A user or group in the `system:` or `kubeadm:` namespace (`system:masters`, `system:nodes`, `system:node:<name>`, `system:kube-controller-manager`, `system:kube-scheduler`, `kubeadm:cluster-admins`) needs `SignOptions.KubernetesReservedIdentity`, the issuer's own permission, on top of the permission to issue `kubernetes-client`. The API server checks no revocation of client certificates: a client certificate stays valid until it expires, whatever go-xkms revokes. A certificate that names a reserved identity, and every certificate under a front-proxy CA, therefore lives at most 24 hours (`ErrValidityExceedsProfile`). RBAC can grant any privilege to any name, so this set covers only the names privileged on every cluster or every kubeadm-built one. Which other users and groups a caller may name is the issuer's decision, made before it calls `SignCSR`.
- **Extensions.** The CSR contributes its key only: its extensions are never copied. An issuer-supplied extension that would replace the profile's key usage, extended key usage or basic constraints is refused, and so is a pre-encoded subject alternative name: `kubernetes-serving` names come only from the issuer's DNS names and IP addresses.

## Kubernetes CA roles

Each Kubernetes CA carries its role as a certificate policy in its own certificate, under the go-xkms arc `1.3.6.1.4.1.29377.101.27`:

| Role | Policy OID |
|---|---|
| cluster | `1.3.6.1.4.1.29377.101.27.1` |
| front-proxy | `1.3.6.1.4.1.29377.101.27.2` |
| serving | `1.3.6.1.4.1.29377.101.27.3` |

The issuer puts the policy in the CA's certificate when it issues the CA. At issue time, both profiles read the role from `IssuerCert`. An issuer with no role, with two roles or with an unknown child of the arc is refused (`ErrKubernetesIssuer`). A role allows these profiles:

| Profile | cluster CA | front-proxy CA | serving CA |
|---|---|---|---|
| `kubernetes-client` | issues; a reserved identity needs the permission | issues only with the reserved-identity permission (`ErrKubernetesReservedIdentity`) | refused (`ErrKubernetesIssuer`) |
| `kubernetes-serving` | issues | refused (`ErrKubernetesIssuer`) | issues |

A front-proxy CA's clients are the API server's aggregation proxy, which asserts any user through request headers, so each of its certificates needs the reserved-identity permission.
