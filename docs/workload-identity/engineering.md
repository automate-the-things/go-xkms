# Workload Identity — Engineering Contract

> **Status: NORMATIVE** · Feature: `workload-identity` · Repo: `go-xkms` · Last verified: 2026-12-27

The contract is `docs/SPEC.md` row `workload-identity`. The tenant is the SPIFFE
trust domain: a tenant identity is `spiffe://<tenant>/<kind>/<name>`, and the
certificate also carries the tenant in `Subject.OrganizationalUnit[0]`, the
tenant key go-qrdb reads. The cluster keeps its own trust domain, the pin every
login verifies under, and no tenant may be that trust domain.

## Exported surface

| Symbol | Where | Contract |
|---|---|---|
| `spiffe.BuildURI(clusterTrustDomain, tenantID, kind, name)` | `pkg/spiffe/spiffe.go:146` | Builds `spiffe://<tenant>/<kind>/<name>`. The cluster trust domain must be valid, and a tenant equal to it is `ErrTenantIsClusterTrustDomain` (`pkg/spiffe/spiffe.go:54`). A tenant that is not a trust-domain name is refused (`pkg/spiffe/spiffe.go:97`). Kind is `user` or `svc` (`pkg/spiffe/spiffe.go:69`, `:72`); name is one path segment. |
| `spiffe.ParseID(u)` | `pkg/spiffe/spiffe.go:165` | Reads a tenant identity back. A URI that is not two path segments of a known kind is skipped (`ok=false`, no error); a malformed tenant is an error. |
| `spiffe.TenantFromURIs(uris, clusterTrustDomain)` | `pkg/spiffe/spiffe.go:206` | Finds the one tenant identity among the SANs. The cluster trust domain as tenant, or two different tenants, is an error (fail-closed). |
| `(*CA).SignCSRWithSPIFFE(ctx, csrPEM, profile, validityDays, trustDomain, tenantID, kind, name)` | `pkg/ca/service_adapter.go:65` | Signs a CSR stamped with the tenant identity under the cluster trust domain, with the service-wide CA. Kind defaults to `user`; name defaults to the subject CN. The same signature is on `pkg/ca/provider` and the `sdk/go` CA. |
| `SignOptions` / `CertificateRequest` `SPIFFETrustDomain`, `TenantID`, `SPIFFEKind`, `SPIFFEName` | `pkg/ca/types.go` | `SPIFFETrustDomain` with `TenantID` requests the SAN (`pkg/ca/ca.go:3109`). `TenantID` always stamps OU[0] (`StampTenant`, `pkg/ca/tenant_subject.go:22`) and records ownership for revocation. |
| `(*CA).SignServiceSVID(ctx, csrPEM, svid)` | `pkg/ca/service_adapter.go:84` | Signs a service's CSR under `x509-svid` with the tenant CA it is given: the caller's URI is the one name, and the tenant is stamped in OU[0]. `pkg/ca/provider` declares it (`ServiceSVIDCA`). |
| `workloadidentity.CheckCSR(csr, id)`, `ErrSVIDTenantCARequired` | `pkg/workloadidentity/issuer.go:38`, `:17` | What a service's CSR may ask for, and the refusal of a tenant without its own CA. ACME finalize and `SignCSR` share both. |

## Invariants

- **One SAN synthesis site.** `pkg/ca/ca.go:3109` builds the URI with
  `spiffe.BuildURI` (`:3118`) on the CSR and keypair paths. A failed build is
  `ErrSigningFailed` wrapping the `pkg/spiffe` cause, before anything is signed.
- **Caller-named profiles take names only from the caller.** `x509-svid` and
  `ipsec-vtep` refuse the synthesis options with
  `ErrTenantSPIFFEWithCallerSANs` (`pkg/ca/profile_contracts.go:98`;
  `signCallerNamedCSR`, `pkg/ca/subordinate.go:53`). The caller passes the
  SPIFFE ID in `SignOptions.SANS`, and `TenantID` stamps OU[0].
- **`x509-svid` binds its trust domain to the tenant.** `ValidateTemplate`
  (`pkg/ca/profile_ipsec_svid.go:236`) requires exactly one URI SAN that is a
  SPIFFE ID whose trust domain equals `OrganizationalUnit[0]` (`:244`); anything
  else is `ErrInvalidSAN`. `ipsec-vtep` refuses any URI.
- **Each tenant's bundle is its own CA.** A tenant's SVIDs are signed by a
  subordinate whose URI name constraint is that tenant's trust domain
  (`(*CA).IssueSubordinateCA`). Another tenant's bundle does not chain them
  (`x509.UnknownAuthorityError`), and that tenant's CA cannot issue them: the CA
  refuses with `ErrNameConstraintViolation` before signing. Tenant CAs created
  through the ACME admin service carry the tenant as their only permitted URI
  domain, in a critical name constraints extension (`CreateTenantRootCA`,
  `CreateTenantIntermediateCA`, `pkg/acme/admin/tenant_service.go:1309`, `:1514`), under the tenant's own root
  or the platform root, so a tenant CA cannot issue another trust domain's
  SPIFFE ID even when it chains to the shared platform root; DNS, IP and email
  names stay unconstrained
  (`TestCreateTenantRootCA_ConstrainsURIsToTenantTrustDomain`,
  `TestCreateTenantIntermediateCA_ConstrainsURIsToTenantTrustDomain`,
  `TestTenantCA_RefusesOtherTenantSPIFFEID`).
- **The control plane is the `system` tenant.** The SO and admin certificates
  are `spiffe://system/user/<CN>` with OU[0] `system` when the adapter has a
  trust domain (`pkg/init/firstboot_adapter.go:101`, `:123`); without one they
  are refused with `ErrNoSPIFFETrustDomain` (`pkg/init/errors.go:104`).

## Seams

- **go-qrdb v0.59.41-alpha.** `sdk.TenantFromClientCert(cert, clusterTrustDomain)`
  (`sdk/go/types_auth.go:230`, aliasing `pkg/auth/mtls.go:276`) names a
  certificate's tenant only when OU[0] and the SAN's trust domain agree, and
  `auth.TenantPrincipalURIs` (`pkg/auth/mtls.go:325`) issues the same form
  (`pkg/spiffe/spiffe.go:21`). The CA's output resolves through that rule
  (`TestSignCSR_TenantResolvesThroughQRDBRule`).
- **One cluster trust domain.** `embeddednode.TrustDomain(cfg)`
  (`pkg/embeddednode/embedded_node.go:301`: `cluster.raft_enrollment.trust_domain`,
  else `embeddednode.DefaultTrustDomain`, `"xkms.cluster"`) is the only source.
  The ACME node URI-SAN hook (`cmd/xkmsd/acme.go`, `clusterACMETrustDomain`) and
  the raft node provisioner (`pkg/server/qrdb_node_cluster_acme.go`,
  `buildClusterCAOptions`) read it, and `EmbeddedNodeStorageConfig` hands it to
  the embedded go-qrdb node as `Auth.ClusterTrustDomain`
  (`pkg/embeddednode/embedded_node.go:327`). That is go-qrdb's cluster-peer domain
  (node SAN `spiffe://<domain>/node/<raftAddress>`, pinned by
  `clusterkeys.Receiver` and `Sender`); left empty it would fall back to
  go-qrdb's `"qrdb.cluster"` (`TestEmbeddedNodeStorageConfig_OneClusterTrustDomain`).
- **go-qrdb tenant IDs (open on go-qrdb).** Both go-xkms tenant-create paths
  refuse an ID that is not a trust-domain name with `spiffe.ValidateTrustDomain`
  (`pkg/spiffe/workload.go:280`), and an ID equal to the cluster trust domain
  (`spiffe.ErrTenantIsClusterTrustDomain`), before go-qrdb is called: the core
  lifecycle that owns /api/v1/tenants on every transport,
  `XKMSService.CreateTenantDetail` (`pkg/xkms/servicer_tenant.go:145`, `:148`;
  `TestCreateTenantDetail_RefusesNonTrustDomainID`), and the ACME admin path,
  `TenantAwareAdminService.CreateTenant`
  (`pkg/acme/admin/tenant_service.go:290`, through
  `refuseNonTrustDomainTenant`, `:67`), as a malformed input error on field
  `id` (`TestCreateTenant_RefusesNonTrustDomainID`,
  `TestCreateTenant_RefusesClusterTrustDomain`). Tenant CA creation,
  `CreateTenantRootCA` and `CreateTenantIntermediateCA`
  (`pkg/acme/admin/tenant_service.go:1175`, `:1376`), refuses the same IDs as a
  malformed input on field `tenant_id` before any key is generated, which
  covers a tenant created directly in go-qrdb
  (`TestCreateTenantCA_RefusesNonTrustDomainID`,
  `TestCreateTenantCA_RefusesClusterTrustDomain`). The admin service learns
  the cluster trust domain through `SetClusterTrustDomain`
  (`pkg/acme/admin/tenant_service.go:202`), wired from `Server.TrustDomain()`
  in `cmd/xkmsd/admin.go:187`; the core path reads `SPIFFETrustDomain()`.
  With no trust domain set the equality check is skipped.
  go-qrdb's own plain create path is still open: go-qrdb v0.59.41-alpha (the
  version go-xkms pins) refuses such an ID on its onboarding path
  (`OnboardTenant`, `pkg/service/tenant_onboarding.go:369`,
  `tenant.ValidateTenantIDTrustDomain`) but not on
  `TenantService.CreateTenant` (`pkg/tenant/service.go:994`), which checks
  only the ID shape. go-xkms refuses such a tenant's CA and its SVID before
  signing; the go-qrdb create path closes upstream.
- **go-quicbaas** receives SVIDs and verifies them against the tenant's bundle.

## ACME issuance

A service gets its SVID at deploy through ACME, with the `x509-svid` order
profile (draft-aaron-acme-profiles).

- **Profile.** The directory lists `x509-svid` in `meta.profiles`
  (`pkg/acme/server/handlers/directory.go:54`, from `orderProfiles`,
  `pkg/acme/server/handlers/order_svid.go:42`). A newOrder naming any other
  profile is `invalidProfile` (`pkg/acme/server/handlers/new_order.go:86`).
- **Identifier.** The order names exactly one `spiffe` identifier
  (`common.AuthzTypeSPIFFE`, `pkg/acme/common/types.go:42`) in canonical form,
  `spiffe://<tenant>/svc/<name>` (`svidIdentity`, `order_svid.go:71`).
- **Authorization.** The account must be bound to a tenant, the identifier
  must be in that tenant, and the tenant must sign with its own CA, never the
  global one (`authorizeSVIDOrder`, `order_svid.go:113`). The tenant binding is
  the authorization: it is saved valid with no challenges and the order is
  created `ready` (`saveSVIDAuthorization`, `order_svid.go:148`).
- **Finalize.** The checks run again against the account as it stands
  (`svidFinalizeIdentity`, `order_svid.go:183`, called at
  `order_finalize.go:858`). The CSR may carry no DNS, IP or email name and no
  other URI, and its CN and OU may only be empty, the service name and the
  tenant (`workloadidentity.CheckCSR`, through `matchesSVIDIdentifier`,
  `order_svid.go:174`). A refused CSR leaves
  the order `ready`. If the tenant has lost its own CA, the order fails
  (`order_finalize.go:1115`).
- **Signing.** The order's SPIFFE ID is the one caller SAN and `TenantID`
  stamps OU[0]; the subject has no CN (`order_finalize.go:1273`). The SVID is
  linted by its own issuer, which admits a URI SAN whose host is a tenant
  rather than an FQDN (`linter.Identifiers.SVID`, `pkg/acme/linter/linter.go:98`;
  `order_finalize.go:1326`). The issued certificate is verified against the
  tenant's CA (`verifyIssued`, `order_finalize.go:465`).

| Refusal | Typed error | ACME problem |
|---|---|---|
| Not exactly one `spiffe` identifier | `ErrSVIDIdentifierRequired` | `malformed` |
| Not canonical `spiffe://<tenant>/<kind>/<name>` | `ErrSVIDIdentifierInvalid` | `malformed` |
| Kind is not `svc` | `ErrSVIDKindNotService` | `rejectedIdentifier` |
| Account not bound to a tenant | `ErrSVIDAccountNotTenantBound` | `unauthorized` |
| Identifier in another tenant | `ErrSVIDOtherTenant` | `unauthorized` |
| Tenant without its own signing CA | `workloadidentity.ErrSVIDTenantCARequired` | `unauthorized` |

## `SignCSR` issuance

`SignCSR` with kind `svc` issues the same certificate as an ACME `x509-svid`
order: `spiffe://<tenant>/svc/<name>` under the `x509-svid` profile, signed by
the tenant's own CA (`signServiceCSR`, `pkg/xkms/servicer_ca_svid.go:71`). The
wire contract, the lifetime and the refusals are in
[certificate-authority/api.md](../certificate-authority/api.md#service-certificates-spiffe_kind-svc).

- **Permission.** `certs:issue_service`, on the caller's own tenant.
- **One CA per tenant.** Both ways choose the CA with
  `entities.Tenant.GetSigningCA`, read its key from `kms.TenantCAKeys`, and
  refuse a tenant without one with `ErrSVIDTenantCARequired`.
- **Policy.** The tenant CA's signature must be one the crypto policies in
  force allow, as for every other issuance.
- **Trust.** Whoever verifies the certificate trusts the tenant's CA. The answer
  holds its chain.

## Tests

| Test | Covers |
|---|---|
| `pkg/ca/spiffe_san_test.go` | SAN and OU[0] stamping on both issuance paths, kind/name overrides, go-qrdb resolution |
| `pkg/ca/profile_ipsec_svid_test.go` `TestX509SVID_*` | `x509-svid` shape and refusals; `TestX509SVID_TenantBundleIsolation` for cross-tenant verification |
| `pkg/spiffe/spiffe_test.go` | Build/parse round trip, cluster-trust-domain refusal, fail-closed tenant matching |
| `pkg/acme/linter/linter_test.go` | The `SVID` admission excludes only the URI-SAN lints |
| `pkg/acme/server/handlers/order_svid_test.go` | `x509-svid` through ACME: directory profile, an SVID with the tenant URI and OU[0] signed by the tenant CA, each refusal above, finalize CSR and lost-CA refusals |
| `pkg/xkms/servicer_ca_svid_test.go` | `SignCSR` of kind `svc`: signed by the tenant CA with its chain, profile, lifetime, and each refusal; other kinds unchanged |
| `pkg/api/transport/signcsr_service_test.go` | The same request and answer on every transport |
| `pkg/workloadidentity/issuer_test.go` | The CSR check and the lifetime both ways share |
| `pkg/acme/admin/tenant_ca_trust_domain_test.go` | Tenant root and intermediate CAs carry the tenant as their permitted URI domain, refuse another tenant's SPIFFE ID, and refuse a non-trust-domain or cluster-trust-domain tenant ID |

## Tenant isolation rules

- A tenant ID is a trust-domain name: lowercase letters, digits, `.`, `-` and `_`.
- A compromised tenant CA stays inside its own tenant.
- A tenant CA's URI constraint excludes the tenant's subdomains.
- Alpha has no migration: a tenant CA created before the URI constraint was added carries none.

### Planned: calls between tenants

A call from one tenant to another needs explicit SPIFFE federation. go-xkms has no federation support yet.
