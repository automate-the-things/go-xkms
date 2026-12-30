# Certificate Authority — API

> **Status: NORMATIVE** · Feature: `certificate-authority` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes are described once in
[`../key-management/api.md`](../key-management/api.md) §"How the six transports
are shaped".

The standalone REST server registers the `/api/v1/ca/*` routes only when a CA
is configured — the `hasCA` predicate in `pkg/api/rest/routes.go`. When none
is, it registers a single fallback `GET /api/v1/ca/bundle` (`noCA`) instead, so
trust distribution never disappears. The unified-server module registers every
route and answers 501 for one whose CA is absent. Every CA route with a gRPC counterpart is
`RouteAuthPermission` and demands the `certs:*` pair gRPC and MCP enforce for
the same operation (the **Auth / permission** column); both variants of
`GET /api/v1/ca/bundle` carry `certs:read`. Admin and Owner hold every one of
them by default. `GET /api/v1/ca/crl` is the one CA route still served to any
authenticated session (`RouteAuthSession`): it has no counterpart on any other
transport (#275), so there is no canonical permission for it to adopt yet.

`GET /v1/ca/bootstrap` is the exception — `GroupRoot`, `RouteAuthPublic`,
unauthenticated by design.

The gRPC/Unix column below reflects the wiring fixed in go-xkms#951: the
CA servicer these RPCs delegate to is per-`Service` state
(`(*Service).SetCA`/`SetCABundler`, `pkg/api/grpc/service_ca.go`), set by
each composition root (`pkg/server`'s Unix listener, `pkg/apimodule`'s
unified-server module) the same way `pkg/api/rest`'s `Config.CA` is. See
[engineering.md](engineering.md#grpcunix-ca-wiring-is-per-service-not-a-package-global-go-xkms951).

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded (`CAService.`) | Auth / permission |
|---|---|---|---|---|---|---|
| CA bundle | `GET /api/v1/ca/bundle` | `GetCABundle` | same as REST | `xkms.ca.bundle` | `GetCABundle` | `certs:read` |
| CA bundle (bootstrap) | `GET /v1/ca/bootstrap` | **MISSING — docs/13** | same as REST | **MISSING — docs/13** | — | **public** |
| CA certificate | `GET /api/v1/ca/certificate` | `GetCACertificate` | same as REST | `xkms.ca.certificate` | `GetCACertificate` | `certs:read` |
| Sign CSR | `POST /api/v1/ca/sign-csr` | `SignCSR` | same as REST | `xkms.ca.sign-csr` | `SignCSR` | `certs:issue` |
| Issue certificate | `POST /api/v1/ca/issue` | `IssueCertificate` | same as REST | `xkms.ca.issue` | `IssueCertificate` | `certs:issue` |
| Revoke | `POST /api/v1/ca/revoke` | `RevokeCertificate` | same as REST | `xkms.ca.revoke` | `RevokeCertificate` | `certs:revoke` |
| Generate CRL (force-regenerate) | `POST /api/v1/ca/crl` | `GenerateCRL` | same as REST | `xkms.ca.crl` | `GenerateCRL` | `certs:read` |
| Get CRL (read, regenerates only if stale/missing) | `GET /api/v1/ca/crl` | **MISSING — #275** | **MISSING — #275** | **MISSING — #275** | **MISSING — #275** | session |
| Revocation status | `GET /api/v1/ca/revoked/{serial}` | `IsRevoked` | same as REST | `xkms.ca.is-revoked` | `IsRevoked` | `certs:read` |
| Offline root: list the signing requests that wait for it | `GET /api/v1/ca/offline/requests` | `OfflineSigningRequests` | same as REST | `xkms.ca.offline-requests` | `OfflineSigningRequests` | `certs:read` |
| Offline root: import a CA certificate it signed | `POST /api/v1/ca/offline/import` | `ImportIssuedCA` | same as REST | `xkms.ca.offline-import` | `ImportIssuedCA` | `certs:issue` |

The `reason` field takes an RFC 5280 CRLReason code. Embedded Go callers name
them with the `sdk/go` constants `CARevocationReason…` (for example
`CARevocationReasonSuperseded` = 4).

### Revoke is confined to the certificate's issuing tenant (go-xkms#1229)

`certs:revoke` — the same permission on REST, gRPC, MCP and the embedded
transport — is necessary but not sufficient: it says a caller's role may
revoke *some* certificate, not *which one*. `XKMSService.RevokeCertificate`
(`pkg/xkms/servicer_ca.go`) makes that second decision by reading the
certificate's issuing tenant back with `CertificateTenant` (`pkg/ca`,
recorded at issuance by `signCSR` into `cert-tenant/<serial>.json`) and
running it through the same tenant-binding check (`ownTenant`) every
other tenant-scoped operation in this service uses:

- A tenant-scoped caller may revoke only a certificate whose recorded
  issuing tenant is its own; a foreign tenant's certificate answers exactly
  like an unknown serial (`*TenantBindingError`, the same not-found shape
  `docs/multi-tenancy` documents elsewhere in this service).
- A system-tenant caller is bound the same way (go-xkms#1406): it may revoke
  only a certificate recorded for the system/platform scope (`""`) — the
  server's own certificates and certificates that carry no tenant record
  (the CA's own root/intermediate chain, a TCG EK/AK/IDevID certificate
  signed by a caller-supplied Signer, a certificate issued before the record
  existed). A TCG EK/AK/IDevID certificate the CA signs records the
  request's tenant like any other issuance, so a tenant's EK/AK/IDevID
  certificate, like any tenant's certificate, answers it exactly like an
  unknown serial.
- `IssueCertificate` binds `req.TenantID` against the caller's own tenant
  before forwarding it to `IssueCertificateRaw`, exactly as `SignCSR`
  already did for `SignCSRWithSPIFFE`'s tenant, so a tenant-scoped caller
  cannot mint a certificate attributed to a different tenant either.

Both built-in roles that carry `certs:revoke` by default — go-qrdb's Admin
role, seeded into every tenant including the system tenant — get the
permission from go-qrdb's own registry (`registerAdminGrants`,
`pkg/permission/builtin_role_grants.go` in go-qrdb); xkms registers no
grant of its own for it.

### Issued certificates carry the tenant as their first OU (go-xkms#1557)

Every certificate `SignCSR`, `IssueCertificate`, TCG enrollment and PIV
attestation issue has the caller's tenant as `Subject.OrganizationalUnit[0]`
and no other OU: an OU the CSR asserts is replaced. A system-tenant caller's
certificates name `system`. The CA refuses a request that reaches it without
a tenant with `ca.ErrTenantRequired`. See
[`engineering.md`](engineering.md#invariants).

### TCG enrollment (`TCGCAService`)

No API surface issues an EK certificate (go-xkms#2876).
The REST route `POST /api/v1/ca/tcg/ek`, the gRPC method
`KeystoreService/IssueEKCertificate`, the MCP tool derived from it
(`xkms_v1_KeystoreService_IssueEKCertificate`, internally
`xkms.ca.tcg.issue-ek`), the `xkmsctl ca tcg issue-ek` command and the SDK's `IssueEKCertificate`
were removed with no backward compatibility: the route answers 404, the RPC
`Unimplemented`, and MCP `tools/list` omits the tool and `tools/call` answers
`-32602` (invalid params, "tool not found"), as for any unknown tool. They already
refused every call (go-xkms#2875), because the request carried no completed
credential activation, which the CA requires before it issues an EK
certificate (TCG EK Credential Profile v2.7 §2.2). EK certificates come only from
ACME `endorse-01` (see [`acme-issuance`](../acme-issuance/engineering.md)) and
from two in-process Go paths, one for a TPM and one for a vTPM:

- **A TPM: `CA.IssueEKCertificate`.** It takes the single-use token
  `CA.CompleteEKActivation` returns once the device has answered the
  credential challenge of `CA.BeginEKActivation` with
  TPM2_ActivateCredential. A token that is missing, spent or expired is
  refused with `ca.ErrTCGEKActivationRequired`, and one minted for another EK
  or tenant with `ca.ErrTCGEKActivationMismatch`. ACME `endorse-01` issues
  through this same call.
- **A vTPM: `CA.NewVTPMEKIssuer`, then `Begin` and `Complete`.** `Begin`
  requires a fresh, affirming boot-layer attestation result for the vTPM's
  host in the request's tenant, and returns two credential challenges, one to
  the vTPM EK and one to the host TPM's EK. `Complete` requires the secrets
  both TPMs recovered with TPM2_ActivateCredential and checks the host's
  result again before it issues. The certificate always carries the virtual
  TPM policy (`evidence.OIDVirtualTPMPolicy`), so it cannot pass for a
  platform TPM's.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth / permission |
|---|---|---|---|---|---|---|
| Issue AK certificate from a bare public key: disabled, because a public key is no TPM-residency proof (go-xkms#3013, #3140). No listener serves it, so it is answered as an unknown method on every transport, whatever the caller's permissions. Use the two device enrollment calls below | `POST /api/v1/ca/tcg/ak` is not registered: 404 or 405, as any absent route | `IssueAKCertificate` is declared in xkms.v1 but not registered: `Unimplemented`, as an unknown RPC | same as REST | not offered | `IssueAKCertificate` returns `transport.ErrMethodNotFound`, connected or not | — |
| Issue AK certificate after credential activation against a verified EK | **MISSING** | **MISSING** | **MISSING** | **MISSING** | **MISSING** — in process only, `(*ca.CA).BeginAKActivation` then `CompleteAKActivation` (`pkg/ca/tcg_ak_activation.go`) | — |
| Sign TCG CSR | `POST /api/v1/ca/tcg/sign-csr` | `SignTCGCSR` | same as REST | `xkms.ca.tcg.sign-csr` | `SignTCGCSR` | `certs:issue` |
| Enroll device (returns an activation challenge, no certificate) | `POST /api/v1/ca/tcg/enroll` | `EnrollDevice` | same as REST | `xkms.ca.tcg.enroll` | `EnrollDevice` | `certs:issue` |
| Complete device enrollment (verifies the activated secret, then issues IAK and IDevID) | `POST /api/v1/ca/tcg/enroll/complete` | `CompleteDeviceEnrollment` | same as REST | `xkms.ca.tcg.enroll-complete` | `CompleteDeviceEnrollment` | `certs:issue` |
| Issue LAK certificate (go-xkms#715) | `POST /api/v1/ca/tcg/lak` | `IssueLAKCertificate` | same as REST | `xkms.ca.tcg.issue-lak` | `IssueLAKCertificate` | `certs:issue` |

A generic issuance request (`IssueCertificate`, `SignCSR` and their REST,
gRPC and MCP forms) that selects the `tcg-ak` or `tcg-iak` profile, by name
or by any registry alias for either, is refused with 403 / `PermissionDenied`
/ `ca.ErrAKProfileRefused` before any key is generated: AK and IAK
certificates are issued only by device enrollment. One that selects the
`tcg-ek` profile, by name or alias, is refused the same way with
`ca.ErrEKProfileRefused`: EK certificates come only from the paths
named above.

Device enrollment takes two calls. `EnrollDevice` returns `enrollment_id`,
`credential_blob` and `encrypted_secret` (TPM2_MakeCredential output) and
issues no certificate. The device runs TPM2_ActivateCredential and sends the
recovered secret with the `enrollment_id` to `CompleteDeviceEnrollment`, which
returns `iak_cert_der` and `idevid_cert_der`. A pending enrollment is single
use and expires after five minutes; a wrong secret is refused with 403, an
unknown or expired id with 404. `SignTCGCSR` refuses raw IDevID CSRs with 403
(`ca.ErrTCGActivationRequired`): IDevID issuance goes through enrollment.

### Certificate storage (`CertService`)

Storage of a certificate against a keystore key — distinct from issuance.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Permission |
|---|---|---|---|---|---|---|
| Save certificate | `POST /api/v1/certs` | `SaveCert` | same as REST | `xkms.saveCert` | `SaveCertificate` | `certs:enroll` |
| List certificates | `GET /api/v1/certs` | `ListCerts` | same as REST | `xkms.listCerts` | `ListCertificates` | `certs:list` |
| Get certificate | `GET /api/v1/certs/{id}` | `GetCert` | same as REST | `xkms.getCert` | `GetCertificate` | `certs:read` |
| Certificate exists | `HEAD /api/v1/certs/{id}` | `CertExists` | same as REST | `xkms.certExists` | `CertificateExists` | `certs:read` |
| Delete certificate | `DELETE /api/v1/certs/{id}` | `DeleteCert` | same as REST | `xkms.deleteCert` | `DeleteCertificate` | `certs:revoke` |
| Save chain | `POST /api/v1/certs/{id}/chain` | `SaveCertChain` | same as REST | `xkms.saveCertChain` | `SaveCertificateChain` | `certs:enroll` |
| Get chain | `GET /api/v1/certs/{id}/chain` | `GetCertChain` | same as REST | `xkms.getCertChain` | `GetCertificateChain` | `certs:read` |
| TLS certificate | `GET /api/v1/tls/{id}` | `GetTLSCertificate` | same as REST | `xkms.getTLSCertificate` | `GetTLSCertificate` | `certs:read` |

#### Certificate storage is tenant-scoped (go-xkms#1228)

Every transport is a thin adapter over the `XKMSService` certificate methods
(`pkg/xkms/servicer_cert.go`): REST `SaveCertHandler` through
`GetTLSCertificateHandler` (`pkg/api/rest/handlers.go:758-986`), gRPC
`SaveCert` through `GetTLSCertificate` (`pkg/api/grpc/service.go:778-989`), and
MCP `handleSaveCert` through `handleGetTLSCertificate`
(`pkg/api/mcp/handlers.go:732-927`). The service resolves the backend through
the caller's tenant (`resolveTenantBackend`,
`pkg/xkms/servicer_helpers.go:102`), which stores a tenant's certificates under
`{tenant}/{keyID}` (`scopeCertKeyID`, `pkg/xkms/backend_tenant.go:70`). Save
and SaveChain take the tenant from the request's `TenantID`, which each
transport fills from the authenticated identity; the other methods read it
from the identity on the context (`scopedTenantIDFromContext`,
`pkg/xkms/servicer_password.go:92`).

- A tenant reads, writes, lists and deletes only its own certificates. The
  platform's certificates (stored unprefixed) and another tenant's are exactly
  as absent as a certificate nobody stored: the same status and the same
  body. A save under an ID another owner uses lands in the caller's own
  namespace and leaves the other certificate untouched.
- A key ID is validated before use, and validation refuses `/`
  (`simpleKeyIDPattern`, `pkg/validation/validation.go:52`), so `tenant-b/web`
  is a malformed ID (`400` / `InvalidArgument` / Invalid params), never a path
  into tenant B's namespace.
- `ListCerts` returns the caller's certificates under the IDs it used, sorted,
  and pages them in the service (`pkg/xkms/servicer_cert.go:186`).
- A platform-scoped caller (no identity, or the system tenant) operates on
  the unscoped store and sees every entry, including `tenant/id` ones.
- `GetTLSCertificate` reads the leaf and the chain from the caller's
  namespace. It never loads the private key, which the bundle does not
  carry, and `chain_pem` omits the leaf when the stored chain opens with
  it (`pkg/xkms/servicer_cert.go:329`).

Wire changes: REST `ListCerts` fills `subject`, `issuer`, `not_before`,
`not_after`, `serial_number` and `certificate_pem`; a missing certificate is
`404` / `NotFound` / Not found on every transport, and a malformed PEM is
`400` / `InvalidArgument` / Invalid params with the service's message
(`keystore: invalid PEM encoding`, `keystore: invalid certificate: ...`).
gRPC's certificate RPCs use the default backend rather than whichever
backend the registry listed first, and report `Unavailable` when no service is
wired. Verified by `pkg/api/rest/handlers_certseal_crosstenant_test.go`,
`pkg/api/grpc/service_certseal_crosstenant_test.go`,
`pkg/api/mcp/handlers_certseal_crosstenant_test.go` and
`pkg/xkms/servicer_certseal_tenant_test.go`.

## SPIFFE identities

`pkg/spiffe` has no network surface. It is reachable in process through
`sdk/go/spiffe`: `TrustDomain`, `WorkloadID`, `InvalidIDError`, `ID`,
`ParseTrustDomain`, `ParseWorkloadID`, `WorkloadIDFromURL`, `ValidatePath`,
`ValidatePathPrefix`, `BuildURI`, `ParseID`, `TenantFromURIs`, `KindUser`,
`KindService`, and every `Err*` sentinel of the package.

## Go SDK packages

| Package | Exports |
|---|---|
| `sdk/go/ca/provider` | `CA`, the interface of `pkg/ca/provider` |
| `sdk/go/certstore` | `New` and `Config`, from `pkg/certstore` |

## Missing coverage, recorded

MCP carries every CA method the gRPC service does, including `SignCSR`
(`xkms.ca.sign-csr`), `IsRevoked` (`xkms.ca.is-revoked`), the offline-root pair
and every enabled TCG method; it lacks only the bootstrap bundle and the Get CRL
read. Every gap above is written as a row rather than omitted, per the
convention, so it is tracked debt with an owner rather than an invisible hole.

**`IssueLAKCertificate` is wired on every transport (go-xkms#715).**
`ca.TCGCA.IssueLAKCertificate` (`pkg/ca/tcg_lak.go`) and the device-side
`pkg/tpm2.(*TPM2).CreateLAK`/`CertifyLAK`/`CertifyKeyWithLAK` primitives are
implemented and tested (`pkg/ca/tcg_lak_test.go`,
`pkg/tpm2/local_attestation_key_simulator_test.go`), and xkey's TPM-backed
WebAuthn/FIDO2 authenticator already attests with the LAK
(`pkg/fido2/authenticator/keybackend/tpm_attestation.go`). A device submits its
evidence to a running `xkmsd` through `POST /api/v1/ca/tcg/lak`, the
`IssueLAKCertificate` RPC, `xkms.ca.tcg.issue-lak` or the embedded transport
(`certs:issue` on each), or with `xkmsctl ca tcg issue-lak`.

**Get CRL is REST-only (#275).** `CA.CRL(ctx)` — the read that only
regenerates when the persisted artifact is missing or stale — is reachable
today solely through `GET /api/v1/ca/crl`. gRPC, the Unix socket transport,
QUIC, MCP, and the embedded transport carry only the force-regenerate verb
(`GenerateCRL`); none of them gained a new verb for the replicated read.
Since `CA.CRL` and `CA.GenerateCRL` differ only in *when* they sign — never
in the shape of what they return — a client on any of those transports gets
an equivalent artifact by calling the existing generate verb; it simply pays
for a signing operation on every call instead of only when necessary.

The public bootstrap route has no non-HTTP equivalent, which is defensible —
its whole purpose is to be reachable by a client that has nothing yet, and HTTP
is what such a client has. Recorded as a gap so the decision is visible rather
than assumed.

### Caller-named profiles take no names over the wire

`ipsec-vtep` and `x509-svid` take their names from the issuing caller
(`SignOptions.SANS`). The wire `SignCSR` request on every transport carries a
profile name but no caller names. Over the wire, these profiles are therefore
refused, with `ErrCallerSANsRequired`, or with `ErrTenantSPIFFEWithCallerSANs`
when the server stamps a tenant SPIFFE identity. They are never issued from
the CSR's names. The one exception is a [service certificate](#service-certificates-spiffe_kind-svc):
the server builds its one name itself and issues it under `x509-svid`. All
others are reached in-process, through the SDK's `TrustedCA`:

- `sdk/go` `ProfileNameIPsecVTEP` and `ProfileNameX509SVID`;
- `SubordinateIssuer.IssueSubordinateCA`;
- `TrustedCASignOptions.SANS` and `TrustedCASignOptions.Validity`;
- `CreateAttestationEvidenceExtension`.

### SPIFFE kind (`spiffe_kind`)

SPEC row certificate-authority. Consumer: go-quicbaas fleet enrolment, which
needs agent certificates of kind `svc` (go-xkms#1659).

`SignCSRRequest.SPIFFEKind` (`json:"spiffe_kind,omitempty"`,
`pkg/api/transport/types.go:1502`) names the kind stamped into the URI SAN
`spiffe://<tenant>/<kind>/<CommonName>`: `user` or `svc`
(`sdk/go/spiffe` `KindUser`, `KindService`). Empty keeps the CA's default,
`user`.
Every transport carries it: REST and QUIC send `spiffe_kind` in the JSON
body when set, gRPC and the Unix socket send the protobuf `spiffe_kind`
(with `tenant_id`), and MCP and the embedded transport pass the request
struct through. The TS SDK's `SignCSRRequest` has `spiffe_kind`.

The service validates it before the CA sees the CSR
(`checkSPIFFEKind`, `pkg/xkms/servicer_ca_spiffe.go:93`):

| Refusal | Cause | REST / QUIC | gRPC / Unix | MCP |
|---|---|---|---|---|
| `ErrSPIFFEKindUnknown` | kind other than `user` or `svc` | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrSPIFFEKindWithoutTenant` | no `tenant_id`: the tenant is the trust domain | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrSPIFFEKindWithoutTrustDomain` | no cluster trust domain configured | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrCSRMalformed` | CSR is not well-formed PKCS#10 | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrSPIFFENameInvalid` | CSR CommonName is not a SPIFFE segment (`spiffe.ValidateName`) | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrSPIFFEKindForbidden` | `svc` without `certs:issue_service` | 403 | `PermissionDenied` | `Forbidden` |

The validation sentinels arrive wrapped in `*xkms.ErrValidation`; the
permission refusal is a `*xkms.SPIFFEKindPermissionError` naming the kind
and the permission. `sdk/go` re-exports them as `ServiceErrSPIFFEKind*`,
`ServiceErrCSRMalformed` and `ServiceSPIFFEKindPermissionError`. The mappings
are `pkg/api/rest/handlers_ca.go:91`, `pkg/api/grpc/service_ca.go:184` and
`pkg/api/mcp/errors_cert.go:75`.

`svc` mints a workload identity, so it needs `certs:issue_service`
(`pkg/auth/permissions.go:61`) on top of the route's own gate. No route
names it, since only the request body shows it is needed; the service checks
it below the transport gate, as it does `ssh:service`
(`pkg/apimodule/module_grants.go:239`). Admin and Owner hold it by default;
no other built-in role does, so a tenant grants it explicitly to the role
that enrols fleet agents. `user` needs nothing beyond the route's gate.

### Service certificates (`spiffe_kind` `svc`)

A `SignCSR` request of kind `svc` is signed by the tenant's own CA, not by the
service-wide CA that signs every other request (`signServiceCSR`,
`pkg/xkms/servicer_ca_svid.go:71`). It is the CA that signs the tenant's ACME
`x509-svid` orders, so a service has one issuer whichever way it asks:

- **Profile.** `x509-svid`, whether `profile` names it or is empty. The one name
  is the URI `spiffe://<tenant>/svc/<CommonName>`; the subject has no common
  name, and `OU[0]` is the tenant.
- **Lifetime.** `validity_seconds` (`ValiditySeconds`), one hour when left out
  and 24 hours at most. `validity_days` is refused here, and `validity_seconds`
  is refused for any other request.
- **Chain.** `chain_pem` holds the tenant's CA and the CAs above it, up to the
  root. Whoever verifies the certificate trusts the tenant's CA.
- **CSR.** It may repeat the tenant, the service name and the SPIFFE ID, and may
  ask for no other name.

| Refusal | Cause | REST / QUIC | gRPC / Unix | MCP |
|---|---|---|---|---|
| `workloadidentity.ErrSVIDTenantCARequired` | the tenant has no active signing CA; the service-wide CA never signs in its place | 403 | `PermissionDenied` | `Forbidden` |
| `ErrServiceTenantInactive` | the tenant is suspended, disabled or deleted | 403 | `PermissionDenied` | `Forbidden` |
| `ErrServiceValidityDays` | `validity_days` on a service certificate request | 400 | `InvalidArgument` | `InvalidParams` |
| `workloadidentity.ErrSVIDLifetimeInvalid` | `validity_seconds` below zero or above 24 hours | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrValiditySecondsNotService` | `validity_seconds` on any other request | 400 | `InvalidArgument` | `InvalidParams` |
| `ErrServiceProfile` | a profile other than `x509-svid` | 400 | `InvalidArgument` | `InvalidParams` |
| `workloadidentity.ErrSVIDCSRName` | the CSR asks for another name | 400 | `InvalidArgument` | `InvalidParams` |

A tenant CA key or record that cannot be read, or a key that is not the one the
CA certificate names (`ErrServiceTenantCAMismatch`), fails the request; nothing
is issued.

### Key binding is in-process only

The `code-signing` profile is issuable on every transport: its CSR checks
(`ErrSubjectNotCommonNameOnly`, `ErrSubjectAltNameNotPermitted`,
`ErrCARequestNotPermitted`, `ErrKeyUsageNotPermitted`,
`ErrExtKeyUsageNotPermitted`) run on the CSR alone. Binding the certificate to
a keystore key (`TrustedCASignOptions.BoundKey`, refused with
`ErrCABoundKeyNotFound` or `ErrCABoundKeyMismatch`) has no wire field and is
reached through the SDK's `TrustedCA` only. See
[engineering.md](engineering.md#built-in-profiles).

## Request and response schemas

Go types in `pkg/api/transport/types.go` (re-exported by `sdk/go/transport`),
protobuf in `pkg/api/grpc/proto/xkmsv1/xkms.proto`. Certificates are carried as
PEM; CRLs as PEM (`POST /api/v1/ca/crl`'s JSON response) or raw DER with
`Content-Type: application/pkix-crl` (`GET /api/v1/ca/crl`'s body — no JSON
envelope, since the payload *is* the CRL); serials as hex strings on the wire
and `*big.Int` in Go.

`SignOptions` and `CertificateRequest` (`pkg/ca`) carry profile, validity, SANs
and algorithm. A request that omits validity gets `DefaultValidityPeriod()`;
one that omits algorithm gets `DefaultKeyAlgorithm()`.

## Status and error mapping

Standard mapping ([`../key-management/api.md`](../key-management/api.md));
CA-specific cases:

| Condition | REST | gRPC / Unix | MCP |
|---|---|---|---|
| caller lacks the route's `certs:*` permission | 403 | `PermissionDenied` | error object |
| CA not configured | standalone server: 404, the route is not registered (`hasCA`, `pkg/api/rest/routes.go`); unified-server module: 501 | `Unavailable` (`ErrCANotConfigured`, `pkg/api/grpc/service_ca.go`) | error object |
| CA not initialized | 503 | `Internal` | error object |
| the profile or a crypto policy refuses the request | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| an AK profile or the publisher profile on generic issuance | 403 | `PermissionDenied` | `Forbidden` |
| the common name already has a certificate (`ca.ErrCertificateAlreadyExists`) | 409 | `Internal` | error object |
| revoke: the serial was not issued to the caller's tenant | 404 | `Internal` | Not found |
| revoke: a reason RFC 5280 does not assign (7, or outside 0-10) | 400 | `InvalidArgument` | JSON-RPC `-32602` |
| already revoked | 500 | `Internal` | error object |
| `GET /api/v1/ca/crl`, no CA configured | as "CA not configured" above | n/a — not exposed on this transport | n/a — not exposed on this transport |
| `GET /api/v1/ca/crl`, `ca.ErrCRLNotFound` mapped | 404 | n/a — not exposed on this transport | n/a — not exposed on this transport |
| device enrollment: the packed CSR fails verification | 500 | `Internal` | error object |
| enrollment completion: the activated secret does not match | 403 | `PermissionDenied` | `Forbidden` |
| enrollment completion: enrollment unknown or expired | 404 | `NotFound` | Not found |
| too many pending enrollments (`ca.ErrTCGEnrollmentLimit`) | 503 | `Internal` | error object |

Handlers: `pkg/api/rest/handlers_ca.go`, `handlers_ca_bundle.go`,
`handlers_ca_tcg.go`; `pkg/api/grpc/service_ca_bundle.go`;
`pkg/api/mcp/handlers_ca.go`, `handlers_ca_tcg.go`.

`GET /api/v1/ca/crl` self-heals a missing artifact rather than reporting it
missing: `CA.CRL` regenerates and persists a CRL the first time it is called
for an issuer that has never published one, so `ca.ErrCRLNotFound` reaching
the transport layer (and the 404 mapping above) requires a CA configured
with no issuing certificate at all — a misconfiguration the not-initialized
and not-configured cases above already cover in practice. The mapping exists
for completeness and for any future caller that reads the persisted artifact
directly rather than through `CA.CRL`.

## Pagination

`ListCertificates` (`GET /api/v1/certs`) takes `ListOption` values and pages
through the same shared `transport.PageRequestFromQuery` implementation
every REST list endpoint uses; see
[`../key-management/api.md`](../key-management/api.md) §"Pagination" for the
`page` / `page_size` / `sort_field` / `sort_order` query parameters and the
**400** an invalid one gets. With no `page` parameter every matching
certificate is returned. `GenerateCRL` and `CA.CRL` both return the whole
current CRL and are deliberately not paged — a partial CRL is a security
defect, not a convenience.

## Versioning and deprecation

CA routes are `/api/v1/ca/*`; the bootstrap route is `/v1/ca/bootstrap` — a
different prefix, deliberately, because it predates and outlives the
authenticated API's versioning. gRPC package `xkmsv1`. Nothing here is
deprecated.
