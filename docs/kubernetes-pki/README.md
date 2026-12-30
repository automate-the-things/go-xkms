# Kubernetes PKI

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant that runs the Kubernetes API on the trusted platform gets its cluster's certificates from `TrustedCA`: a per-cluster intermediate under the tenant CA, a front-proxy CA, a client profile that carries the Kubernetes user and groups with the tenant kept in OU[0], and a serving profile. Every certificate renews through ACME ARI, and no CA key leaves go-xkms. go-trusted-platform consumes it, through go-quicbaas, for its Kubernetes cluster lifecycle. It is compiled only under the shared build tag `kubernetes`, off by default, so a build without it carries no Kubernetes surface.

## Acceptance

Behind the `kubernetes` build tag, off by default in go-xkms. Per tenant cluster, `TrustedCA` issues a cluster intermediate and a front-proxy CA under the tenant CA, each confined to the `kubernetes-client` and `kubernetes-serving` profiles instead of name constraints. `kubernetes-client` takes the user and its groups from the issuer, never the CSR, and writes them as CN and a multi-valued O with the tenant in OU[0] and no SAN; `kubernetes-serving` takes DNS and IP names from the issuer and asserts server authentication. Key types follow each profile's key policy. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `ECDSA` on `P-256`. Both are ACME order profiles and renew through ARI. A group in the reserved set (`system:masters`) needs its own permission. Acceptance: an unmodified API server authenticates a client certificate as the user and groups named, and a CSR that names its own groups is refused.

## Planned, and what is on main

The feature is planned: the Acceptance section above is the target. On main today, `pkg/ca` built with the `kubernetes` tag has the two profiles with the checks of the sections above and below, and the CAs of a cluster are created, read, rotated and deleted over the admin API ([The CAs of a cluster](#the-cas-of-a-cluster)). `KubernetesClientSubject` encodes the subject of a client certificate for `SignOptions.RawSubject`.

| Profile | Keys | Default lifetime | Longest lifetime |
|---|---|---|---|
| `kubernetes-client` | ECDSA P-256 or P-384, or RSA of at least 2048 bits | 24 hours | 30 days; 24 hours for a reserved identity or under a front-proxy CA |
| `kubernetes-serving` | the same | 30 days | 90 days |

A Kubernetes CA issues through these two profiles only: any other profile under it is refused (`ErrKubernetesIssuer`), also in a build without the tag.

Not built yet: the ACME orders for the two profiles, an API, CLI or SDK call that issues a certificate through them, an `xkmsctl` command for a cluster's CAs, and the acceptance test against an unmodified API server.

## The CAs of a cluster

One call makes two CAs for a cluster: the cluster CA and the front-proxy CA. No call makes a serving CA; the cluster CA serves.

| Operation | REST and QUIC, under `/api/v1/tenants/{id}/kubernetes/clusters` | `AdminService` RPC | Permission |
|---|---|---|---|
| create | `POST` | `CreateKubernetesClusterCAs` | `ca:create` |
| read | `GET /{cluster}` | `GetKubernetesClusterCAs` | `ca:read` |
| rotate | `POST /{cluster}/rotate` | `RotateKubernetesClusterCAs` | `ca:update` |
| sweep | `POST /{cluster}/sweep` | `SweepKubernetesClusterCAs` | `ca:update` |
| delete | `DELETE /{cluster}` | `DeleteKubernetesClusterCAs` | `ca:update` |

Delete asks for `ca:update` because go-qrdb has no permission to delete a CA. The unified listener derives one MCP tool from each RPC; the standalone ACME admin server names its MCP methods `admin.createKubernetesClusterCAs` and so on. The Go SDK has the same five calls on its tenant CA client (`sdk/go/acme/client/admin`).

- **Request.** `cluster_name` is 1 to 49 lower-case letters, digits or `-`, beginning and ending with a letter or digit. `validity_years` is 0 to 100; 0 means 5 years. Neither CA outlives the tenant's root. `key_algorithm` is optional and names the algorithm of both keys as the tenant's other CA requests do, `ECDSA-P384`, `RSA-3072` or `Ed25519` for example. A rotation over REST takes the name from the path, and its body may be empty.
- **Answer.** `cluster_ca` and `front_proxy_ca` carry each CA's certificate, serial number, validity and status, never its key. `previous` holds the CAs that rotations replaced and that have not expired. `pending_deletion` names the replaced CAs whose keys are still to be deleted, and is absent when there are none.
- **Keys.** Each CA has a key of its own in the tenant's key backend, so two clusters of one tenant share no CA and refuse each other's certificates. A creation without `key_algorithm` makes ECDSA keys on P-256. A rotation without it keeps the algorithm of the CA each key replaces. In every case the key backend must declare the algorithm and the tenant's crypto policy must allow it before a key is made. Otherwise the call is refused, the cluster's CAs stay as they are and no key is left behind. When the policy no longer allows the algorithm in use, or never allowed P-256, name an allowed one.
- **Parent.** The tenant's own active root CA issues both. A tenant without one is refused, and so is one whose key backend holds another root than its record names.
- **Default issuer.** Neither CA is ever the tenant's default issuer, and the call that creates an ordinary intermediate CA refuses their purposes, `kubernetes-cluster` and `kubernetes-front-proxy`.
- **Rotation.** The old CAs issue until both new ones are active, then issue nothing, and their keys are deleted. The cluster must trust the CAs in `previous` too until the certificates they issued are renewed.
- **Sweep.** A rotation succeeds even when a replaced key cannot be deleted. Its answer, and every later read, then names that CA in `pending_deletion`. The sweep deletes such keys. It makes no new CA and does not touch the ones in use, so repeat it until it succeeds; it also succeeds when nothing is pending. Like a deletion, it works for a tenant that is not active. Deleting the cluster's CAs is no substitute, because that revokes the CAs in use.
- **Deletion.** Every CA of the cluster is revoked first, then its key is deleted. When a key cannot be deleted the call fails: repeat it until it succeeds. The name may be used again afterwards. A CA deleted while another replica was still creating it stays in the tenant record for an hour, and every deletion until then deletes its key again. The API server checks no revocation, so remove the CAs from the cluster's trust files as well.
- **Interrupted creation.** A CA with the status `creating` issues nothing. Deleting the cluster's CAs removes it. After a deletion within an hour of the interrupted creation, delete once more when that hour is over: this removes a key the backend finished late, and the entry that names it.

| Refusal | REST and QUIC | gRPC | MCP (standalone) |
|---|---|---|---|
| built without the tag `kubernetes`, or the service has no tenant key store or no issuer signature policy | 501 | `Unimplemented` | `-32005` |
| the cluster already has CAs | 409 | `AlreadyExists` | `-32004` |
| a deletion or another rotation came in between | 409 | `Aborted` | `-32004` |
| no such cluster, no tenant root CA, or another tenant | 404 | `NotFound` | `-32001` |
| a malformed name or validity, or a key algorithm that is unknown, that the key backend does not make or that the crypto policy does not allow | 400 | `InvalidArgument` | `-32602` |

The embedded client (`pkg/acme/client`) has no issuer signature policy, so it creates and rotates no cluster CAs and says so in its error (`ErrIssuerPolicyNotConfigured`). It does check the issuer of every Kubernetes certificate against its tenant records.

## Trust boundaries

- **Tenant.** The API server's x509 authenticator reads only the subject CN (the user) and O (the groups); it never reads OU. OU[0] carries the tenant for go-xkms itself: `SignCSR` writes the caller's tenant there, replacing any OU the issuer named, so a certificate never carries another tenant's OU[0]; `kubernetes-client` refuses an issuance without a tenant, and revocation and audit key on OU[0]. Isolation between tenants at the API server comes from the per-cluster intermediate: a cluster's `--client-ca-file` and front-proxy CA name only its own cluster intermediate and front-proxy CA, never the tenant CA, the root or any CA that signs for another tenant. A cluster that trusted a CA signing for several tenants would accept any tenant's certificate for any user or group its RBAC grants.
- **Issuer.** Both profiles issue only under a Kubernetes CA of the issuing tenant, never under the CA's own key: the caller signs with that CA's key (`SignOptions.Signer`) under its certificate (`SignOptions.IssuerCert`). `IssuerCert` must be a CA allowed to sign certificates, hold the signer's key, name the issuing tenant as its one OU and carry exactly one role marker (below). It must also be a certificate the tenant's own root signed, be inside its validity, and be held active by the tenant's CA record. The tenant itself must be active: a suspended, disabled or deleted tenant issues nothing. The profiles read the root and the record through a lookup the server sets (`SetKubernetesIssuerLookup`), never from the request; without the lookup, or when the record cannot be read, they refuse. A CA that another tenant's root or the shared CA signed is refused, even when it names the tenant. Anything else is refused (`ErrKubernetesIssuer`).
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
