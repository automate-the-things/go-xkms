# Attestation Verifier — API

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-12-27

Transport shapes:
[`../key-management/api.md`](../key-management/api.md).

## Not a transport of its own

`pkg/attestation` has no REST route, gRPC method, QUIC handler or MCP tool
(its `appraisal` subpackage's signing-key and appraisal verbs do; see
[below](#repository-signing-keys) and
[the appraisal section](#endorsements-reference-values-and-quote-appraisal)).
It runs inside existing capabilities — `SignCSR`, TCG device enrollment and
the ACME `device-attest-01` challenge — gating whether they succeed, not
exposing a new one. The route itself is
documented in [`../certificate-authority/api.md`](../certificate-authority/api.md):

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Sign CSR | `POST /api/v1/ca/sign-csr` | `SignCSR` | same as REST | `xkms.ca.sign-csr` | `SignCSR` | `certs:issue` |

## The fields this feature reads on that request

`transport.SignCSRRequest` (`pkg/api/transport/types.go:1505-1509`) carries
five optional fields, present on every transport that reaches `SignCSR`
because they live on the shared request struct, not a REST-only body:

| Field | JSON | Meaning |
|---|---|---|
| `AttestationFormat` | `attestation_format` | wire format tag: `"tpm2"`, `"yubikey-piv"`, `"android-key-attestation"`, `"dice"` |
| `AttestationChain` | `attestation_chain` | leaf-first DER certificate chain |
| `AttestationData` | `attestation_data` | format-specific evidence (carried through; not read by this feature — see below) |
| `AttestationSig` | `attestation_sig` | signature over `AttestationData` (likewise carried through, not read here) |
| `AttestationNonce` | `attestation_nonce` | the challenge `enforceAttestationInvariants` compares against the format's attested challenge |

A request with `AttestationChain` empty is `ErrAttestationVerificationFailed`
("empty attestation chain"); a request with `AttestationFormat` set to a
format with no configured verifier is `ErrAttestationFormatNotConfigured` if
*some* formats are configured, or `ErrAttestationNotConfigured` if *none*
are — the distinction exists so an operator can tell "this deployment has no
attestation anchors at all" from "this deployment has anchors, but not for
what you sent" (`pkg/xkms/servicer_ca.go:528-544`).

`AttestationData`/`AttestationSig` are accepted on the wire but not consumed
by `verifyCSRAttestation`/`enforceAttestationInvariants` — those two fields
belong to the `AttestationStatement.Signature` shape this feature's
`Verifier.Verify`/`VerifySignature` can check, which the CSR-gate path does
not call (see [`architecture.md`](architecture.md) §"Two checks belong to
different call paths"). Do not infer that setting them changes CSR-signing
behavior today.

## Repository signing keys

The repository signing-key verbs (#1697) are served on every transport.
Each acts on the caller's tenant. Without an
Appraiser wired, each returns `ErrNotConfigured`.

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Bind a repository | `PUT /api/v1/attestation/signing-keys` | `SetSigningKeyBinding` | same as REST | `attestation.signing_key.set` | `SetSigningKeyBinding` | `attestation_signing_keys:bind` |
| List bindings | `GET /api/v1/attestation/signing-keys` | `ListSigningKeyBindings` | same as REST | `attestation.signing_key.list` | `ListSigningKeyBindings` | `attestation_signing_keys:list` |
| Read a binding | `GET /api/v1/attestation/signing-keys/binding?repository=` | `GetSigningKeyBinding` | same as REST | `attestation.signing_key.get` | `GetSigningKeyBinding` | `attestation_signing_keys:get` |
| Remove a binding | `DELETE /api/v1/attestation/signing-keys/binding?repository=` (204) | `DeleteSigningKeyBinding` | same as REST | `attestation.signing_key.delete` | `DeleteSigningKeyBinding` | `attestation_signing_keys:bind` |
| Resolve a repository's key | `GET /api/v1/attestation/signing-keys/resolve?repository=` | `ResolveSigningKey` | same as REST | `attestation.signing_key.resolve` | `ResolveSigningKey` | `attestation_signing_keys:get` |
| Sign a release CoRIM | `POST /api/v1/attestation/signing-keys/sign` | `SignReleaseCoRIM` | same as REST (server side) | `attestation.signing_key.sign` | `SignReleaseCoRIM` | `attestation_signing_keys:sign` |

USB returns `ErrNotSupported`. A repository path contains slashes
(`"org/app"`), so the REST routes take it as the `repository` query
parameter (`pkg/api/rest/wire/signing_key.go:16-30`). The gRPC methods
are `pkg/api/grpc/proto/xkmsv1/xkms.proto:1105`–`:1134`. MCP routes them in
`pkg/api/mcp/server.go:562`–`:567`. The TypeScript SDK serves them as
`client.signingKeys` (`sdk/ts/src/clients/signingKey.ts`).

Fields (JSON): a binding is `repository`, `key_id`, `backend` (omitted when
it is the default backend) and `updated_at`. A resolution is `repository`,
`key_id`, `backend` and `default`, where `default` is true when the key is
the release key `release-signing`.

| Condition | Sentinel | Class (HTTP) |
|---|---|---|
| no Appraiser wired | `ErrNotConfigured` | unavailable (503) |
| caller lacks the permission | `ErrSigningKeyForbidden` | permission denied (403) |
| bad repository path, key ID or backend; nil request | `ErrInvalidRepository`, `ErrInvalidSigningKey`, `ErrNilRequest` | invalid argument (400) |
| get or delete of an unbound repository | `ErrRecordNotFound` | not found (404) |
| store failure | `ErrStoreUnavailable` | unavailable (503) |
| signing with a key or backend that does not exist | `xkms.ErrKeyNotFound`, `xkms.ErrBackendNotFound` | not found (404) |
| signing a CoRIM that does not parse | `refvalue.ErrMalformed` | invalid argument (400) |
| signing with a key type COSE cannot use, or a bound key version that is gone or changed | `refvalue.ErrUnsupportedKey`, `KeyVersionMissingError`, `RepositorySigningKeyChangedError` | failed precondition (409) |

The classes come from `apierrors.SigningKeyClassOf`
(`pkg/api/apierrors/tables.go:370`); a key-policy refusal has the class it has
on every other signing call.

## Endorsements, reference values and quote appraisal

The appraisal verbs of `XKMSService` (`pkg/xkms/servicer_attestation.go`)
are served over REST, QUIC, MCP, gRPC, the Unix socket and the embedded transport. Routes are declared at
`pkg/api/rest/routes.go:530-538`, handled in
`pkg/api/rest/handlers_attestation_appraisal.go:152-238` and called through
`pkg/api/rest/wire/attestation_appraisal.go:58-178`. Every sdk/go `Client` carries them
(`transport.Client` embeds `AttestationAppraisalService`, re-exported at
`sdk/go/attestation_appraisal.go:38`). A write sent to a follower is answered
with the leader redirect before any other error.
QUIC rides the same REST wire client
(`pkg/api/transport/quic/transport_attestation_appraisal.go:27-32`). MCP
routes the tools in `pkg/api/mcp/server.go:571-578`, handles them in
`pkg/api/mcp/handlers_attestation_appraisal.go:55-115` and calls them from
`pkg/api/transport/mcp/transport_attestation_appraisal.go:45-91`.

| Method and path | Verb | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `PUT /api/v1/attestation/endorsements` | `PutAttestationEndorsement` | yes | yes | same as REST | `attestation.endorsement.put` | yes | `attestation_endorsements:create` |
| `GET /api/v1/attestation/endorsements?kind=` | `ListAttestationEndorsements` | yes | yes | same as REST | `attestation.endorsement.list` | yes | `attestation_endorsements:list` |
| `DELETE /api/v1/attestation/endorsements?name=` | `DeleteAttestationEndorsement` | yes | yes | same as REST | `attestation.endorsement.delete` | yes | `attestation_endorsements:delete` |
| `PUT /api/v1/attestation/reference-values` | `PutAttestationReferenceValues` | yes | yes | same as REST | `attestation.reference_values.put` | yes | `attestation_reference_values:create` |
| `GET /api/v1/attestation/reference-values` | `ListAttestationReferenceValues` | yes | yes | same as REST | `attestation.reference_values.list` | yes | `attestation_reference_values:list` |
| `GET /api/v1/attestation/reference-values/entry?name=` | `GetAttestationReferenceValues` | yes | yes | same as REST | `attestation.reference_values.get` | yes | `attestation_reference_values:get` |
| `DELETE /api/v1/attestation/reference-values/entry?name=` | `DeleteAttestationReferenceValues` | yes | yes | same as REST | `attestation.reference_values.delete` | yes | `attestation_reference_values:delete` |
| `POST /api/v1/attestation/appraise` | `AppraiseAttestationQuote` | yes | yes | same as REST | `attestation.appraise` | yes | `attestation_verifier:verify` |

An MCP delete returns its request; the MCP error codes follow the same
classes (`pkg/api/mcp/handlers_attestation_appraisal.go:43-52`); a refused
evidence error's message starts with `EVIDENCE_REFUSED: `.

USB: a USB device holds no tenant endorsements or reference values, so each
of the 8 verbs returns `ErrNotSupported`
(`pkg/api/transport/usb/transport_attestation_appraisal.go:30-67`).

### Device evidence

The Verifier appraises TPM quotes. It does not appraise Android key
attestation chains: no library method and no verb does, and the
`android-root` endorsement kind is stored for the relying party's own use of
`pkg/attestation` (`VerifyAndroidDeviceKey`, which requires an allow-listed
application).

A quote request may carry the TPM's EK certificate. It is not a check of its
own: with the AK certificate it decides the result's `root_class`
(`pkg/attestation/appraisal/verifier.go:1557`). An EK certificate the AK
certificate does not name is not used.

### Appraise request

`AppraiseQuoteRequest` (`pkg/attestation/appraisal/verifier.go:212-275`):

| JSON | Required | Meaning |
| --- | --- | --- |
| `ak_certificate_pem` | yes | AK certificate, leaf first, then its intermediates |
| `quote`, `signature`, `nonce` | yes | marshaled `TPMS_ATTEST`, the AK's signature over it, and the original nonce, which is the quote's qualifying data unless the request has a `provider_document` |
| `pcrs` | yes | the values read for the quoted selection |
| `reference_values` | yes | name of the stored reference values |
| `ek_certificate_pem` | no | EK certificate, leaf first, then its intermediates |
| `event_log` | no | TCG crypto-agile event log |
| `pcr_bank` | no | bank the PCRs were quoted in; read with `launch_log` |
| `launch_log` | no | node measurement log; each quoted register it logs launches on is judged as a launch register |
| `ima_log` | no | kernel binary IMA list (`ima-ng`, `ima-sig`, `ima-modsig`, `ima-buf`), proven against quoted register 10; the size each transport carries is in §"The IMA list" below |
| `provider_document` | no | `provider`, `document` and, for a provider that detaches it, `signature`: the identity document the machine's cloud provider signed; changes the quote's qualifying data, see below |

An absent `launch_log` or `ima_log` is not the same as an empty one: an empty
one is evidence and is judged.

With a `provider_document` the request still carries the original nonce in
`nonce`. The quote then carries the binding over that nonce and the document
(`placement.Binding`), in the hash of the register bank it selects, as its
qualifying data. REST and QUIC send the document. The protobuf request has no
field for it, so the gRPC, Unix socket and MCP clients refuse a request with a
document before they send anything (`pbconv.ErrProviderDocumentNotCarried`).

### gRPC and the Unix socket

The gRPC RPCs are declared at `pkg/api/grpc/proto/xkmsv1/xkms.proto:1138-1177`,
each with a `qrdb.v1.permission` option equal to the Auth column above. The
`Service` serves them at `pkg/api/grpc/service_attestation_appraisal.go:84-197`
and classifies errors with the shared table below
(`pkg/api/grpc/service_attestation_appraisal.go:65-77`). The Unix socket
registers the same `Service` (`pkg/api/unix/grpc_server.go:346`). The gRPC and
Unix transports call the RPCs through `pbconv.AttestationAppraisalClient`
(`pkg/api/grpc/pbconv/attestation_appraisal.go:507`), from
`pkg/api/transport/grpc/transport_attestation_appraisal.go:39-110` and
`pkg/api/transport/unix/transport_attestation_appraisal.go:39-110`.

| RPC | Request | Response | Permission |
| --- | --- | --- | --- |
| `PutAttestationEndorsement` | `PutAttestationEndorsementRequest` | `AttestationEndorsement` | `attestation_endorsements:create` |
| `ListAttestationEndorsements` | `ListAttestationEndorsementsRequest` | `ListAttestationEndorsementsResponse` | `attestation_endorsements:list` |
| `DeleteAttestationEndorsement` | `DeleteAttestationEndorsementRequest` | `DeleteAttestationEndorsementResponse` | `attestation_endorsements:delete` |
| `PutAttestationReferenceValues` | `PutAttestationReferenceValuesRequest` | `AttestationReferenceValues` | `attestation_reference_values:create` |
| `GetAttestationReferenceValues` | `GetAttestationReferenceValuesRequest` | `AttestationReferenceValues` | `attestation_reference_values:get` |
| `ListAttestationReferenceValues` | `ListAttestationReferenceValuesRequest` | `ListAttestationReferenceValuesResponse` | `attestation_reference_values:list` |
| `DeleteAttestationReferenceValues` | `DeleteAttestationReferenceValuesRequest` | `DeleteAttestationReferenceValuesResponse` | `attestation_reference_values:delete` |
| `AppraiseAttestationQuote` | `AppraiseAttestationQuoteRequest` | `AttestationResult` | `attestation_verifier:verify` |

The error classes map to gRPC codes: Unavailable to `Unavailable`,
InvalidArgument to `InvalidArgument`, NotFound to `NotFound`,
FailedPrecondition to `FailedPrecondition`; an error the table does not
classify is `Internal`, and a caller without the permission gets
`PermissionDenied`. A refused evidence error carries `EVIDENCE_REFUSED` in
its `ErrorInfo`.

### The IMA list

`AppraiseAttestationQuote` takes the Linux kernel's IMA measurement list, in
the kernel's binary form, in the optional request field `ima_log` (`IMALog`
in Go). It adds the `ima-log` check to the result, and the claims
`ima_measurements` and `ima_policy_exceptions`. A request without the field
gets neither. A field that is set and empty is a list: it is judged as
malformed evidence.

| Transport | How the list travels | Limit |
| --- | --- | --- |
| REST, QUIC | `ima_log` in the JSON body, base64 | 4 MiB for the whole body; a list of about 3 MiB fills it |
| gRPC, Unix | `optional bytes ima_log` in the protobuf request | 4 MiB for the whole message, unless the server sets another limit |
| MCP | `ima_log` in the tool's arguments, base64 | 4 MiB for the whole JSON-RPC request; a list of about 3 MiB fills it |
| Embedded | `IMALog` in the Go request | none of its own |
| USB | not carried: every appraisal verb returns `ErrNotSupported` | - |

The limit covers the whole request: the quote, the certificate and the event
log count too. On every transport the Verifier reads at most 64 MiB and
1,000,000 entries; a list over that is not judged and its check is `absent`.

The Go clients for REST, QUIC and MCP measure the request first and send
nothing that is over the limit. Over gRPC and the Unix socket the Go client
sends the request and the server refuses it, because the server sets the limit:
a program that runs the Unix socket server of `pkg/api/unix` can raise it with
`MaxRecvMsgSize`. The error names the size and the limit:

| Transport | The Go client's error | A larger request from another client |
| --- | --- | --- |
| REST, QUIC | "attestation evidence is over the request body limit of the REST and QUIC transports", with the size of the body and of the list before base64 | HTTP 413 |
| gRPC, Unix | the server's status `ResourceExhausted` and its text, which names the limit; for a request over 4 MiB the client adds "the attestation request is N bytes (IMA list N bytes)" | `ResourceExhausted` |
| MCP | "attestation evidence is over the MCP request limit", with the size of the request that would have been sent | refused by the MCP listener before a tool runs |

A list is never cut to fit: register 10 is replayed from the first entry. Send
a larger list over gRPC or the Unix socket, or call the service embedded.

The Go clients also refuse a verdict that did not judge the list they sent.
`ErrIMALogIgnored` means the result has no `ima-log` check, or one that was
skipped; a server older than the field answers this way.
`ErrIMALogVerdictContradicted` means the result says verified while the
`ima-log` check did not pass. sdk/go exports them as
`ErrAttestationIMALogIgnored` and `ErrAttestationIMALogVerdictContradicted`.
A client in another language must make the same check itself:
an older server ignores a field it does not know.

### Scope, status codes and errors

Every call is scoped to the caller's tenant. A route is served only when the
server is built with an `XKMSService`; a service without an Appraiser answers
503. Deletes answer 204. An appraisal of evidence that does not verify is a
200 with `verified: false` and the failed checks, not an error.

| Error (`pkg/attestation/appraisal`) | Class | HTTP |
| --- | --- | --- |
| `xkms.ErrNotConfigured`, `ErrStoreUnavailable` | Unavailable | 503 |
| `ErrNilRequest`, `ErrInvalidName`, `ErrInvalidTenant`, `ErrInvalidRepository`, `ErrEndorsementInvalid`, `ErrReferenceValuesRejected`, `ErrInvalidAKIntermediate` | InvalidArgument | 400 |
| `ErrEvidenceRefused` | InvalidArgument | 400, with `reason` `EVIDENCE_REFUSED` |
| `ErrRecordNotFound` | NotFound | 404 |
| `xkms.ErrKeyNotFound` (a repository-signed CoRIM and no release signing key) | FailedPrecondition | 409, under a fixed message without the key ID |
| `auth.ErrUnauthenticated` (the service's own authorization check) | Unauthenticated | 401, under a fixed message |
| `qrdbsdk.PermissionDeniedError` (the service's own authorization check) | PermissionDenied | 403, under a fixed message without the authorizer's reason |

The table is `apierrors.AttestationAppraisalSentinelClasses`
(`pkg/api/apierrors/tables.go:398-421`); REST, MCP and gRPC all classify
through `apierrors.AttestationAppraisalClassOf` (`pkg/api/apierrors/tables.go:425`).
A store failure is shown as the bare `ErrStoreUnavailable` and a signer
refusal without the bound key ID (`apierrors.AttestationAppraisalClientError`,
`pkg/api/apierrors/tables.go:435`).

## Host and container evidence (embedded)

`AppraiseHost` and `AppraiseContainer` are Go calls with no wire form. Their
evidence takes the AK certificate in `AKCertificate` and, when an
intermediate CA issued it, those CA certificates in `AKIntermediates`
(issuer first, leaf excluded); the chain must reach a stored `ak-root`. A nil
entry in `AKIntermediates` is refused with `ErrInvalidAKIntermediate`.

## Generation is a separate capability, already documented

`AttestKey` (generating the statement this feature can verify) is a
`CryptoServicer` capability with its own full transport row —
`POST /api/v1/attest`, gRPC `AttestKey`, MCP `xkms.attestKey`, embedded
`AttestKey` — documented in
[`../key-management/api.md`](../key-management/api.md). This folder does not
repeat that row.

## Go SDK packages

| Package | Purpose | Constructors and main types |
|---|---|---|
| `sdk/go/attestation/appraisal` | Appraises evidence in process; links no client transport or server package | `NewAppraiser`, `NewStore`, `NewMeasurementLog`, `NewResults`, `NewDAOResultStore`, `Appraiser`, `AppraisalCheck`, `AppraisalOutcome`, `AppraiseQuoteRequest`, `ContainerEvidence`, `AttestationResult`, `Endorsement`, `EvidenceRefusedError` |
| `sdk/go/attestation/android` | Android key attestation | `SecurityLevel`, `SecurityLevelSoftware`, `SecurityLevelTrustedEnvironment`, `SecurityLevelStrongBox`, `StatusList`, `ErrNonceMismatch` |
| `sdk/go/userverify` | One-time local user verification: a challenge is answered once and expires | `NewChallenge`, `Challenge`, `Verify`, `ChallengeLifetime`, `ErrChallengeAnswered`, `ErrChallengeExpired`, `ErrNonceFailed`, `ErrVerificationFailed`, `ErrIncomplete` |

## Error mapping

None of these sentinels has a row of its own in the REST and gRPC error
tables, so REST answers 500 (`pkg/api/rest/handlers_ca.go:401`) and gRPC
answers `Internal` (`pkg/api/grpc/service_ca.go:175`). An embedded caller
tests them with `errors.Is`.

| Condition | Sentinel | REST |
|---|---|---|
| no attestation anchors configured for any format | `ErrAttestationNotConfigured` | 500 |
| anchors configured, but not for the requested format | `ErrAttestationFormatNotConfigured` | 500 |
| empty attestation chain | `ErrAttestationVerificationFailed` | 500 |
| chain fails to parse, or fails structural/anchoring validation | `ErrAttestationVerificationFailed` (wrapping `VerifyChainAnchored`'s cause, e.g. `ErrNoTrustAnchors`/`ErrChainNotAnchored`) | 500 |
| evidence does not bind to the CSR's key | `ErrAttestationKeyNotBound` (wraps `attestation.ErrKeyNotBound`) | 500 |
| challenge does not match / format cannot carry one but got one (formats other than `dice`) | `ErrAttestationStale` (wraps `attestation.ErrStaleEvidence`) | 500 |
| `dice`: the nonce does not match, or the request carries none | `ErrAttestationStale` (wraps `dice.ErrNonceMismatch` or `dice.ErrNonceRequired`) | 500 |
| `dice`: the leaf carries no claims set | `ErrAttestationVerificationFailed` (wraps `dice.ErrUccsEvidenceNotFound`); `AllowUnboundAttestationFormats(true)` does not cover it | 500 |
| format's binding mechanism cannot be checked with the evidence given | `ErrAttestationUnbindableFormat` (wraps `attestation.ErrBindingUnavailable`, unless `AllowUnboundAttestationFormats(true)` is set) | 500 |
| Android: no enrollment policy set | `ErrAndroidPolicyNotConfigured` | 500 |
| Android: the attesting application is not on the policy's allow-list, or the list is empty | `ErrAndroidAttestationAppDenied` | 500 |
| Android: verified boot is required and not attested | `ErrAndroidAttestationBootState` | 500 |
| a verifier registered with no trust anchors and no trust store behind it | `ErrAttestationVerifierInvalid` — refused at `SetAttestationVerifiers`, before any request can hit it | fatal at server startup, not a request-time error |

A verifier backed by the trust store (`tpm2`, `android-key-attestation`) may
start with no root. It refuses every attestation until one is imported
(`pkg/xkms/servicer_ca.go:451`).

A CSR with Android evidence also needs an `AndroidEnrollmentPolicy`, set in
process with `SetAndroidEnrollmentPolicy`
(`pkg/xkms/servicer_ca_androidkey.go:127`). It has no configuration key and
the shipped server does not set one, so only a program that embeds the
service can accept Android CSR attestation.

## Other routes that call this feature

TCG device enrollment calls `attestation.VerifyInvariants` too, for the TPM2
format specifically (`CA.SignTCGCSRIDevID`, `pkg/ca/tcg.go:588-599`) — the
TCG-CSR-IDEVID carrier and the generic `SignCSR` carrier above both answer to
the same gate, by design (see [`architecture.md`](architecture.md)). It is
reached by `POST /api/v1/ca/tcg/enroll/complete`
(`pkg/ca/tcg_enrollment.go:208`) and by ACME order finalization
(`pkg/acme/server/handlers/order_finalize.go:2092`). The one-step
`POST /api/v1/ca/tcg/sign-csr` never issues: it is refused with
`ca.ErrTCGActivationRequired` (`pkg/ca/service_adapter.go:234`). Failures of
the gate surface as `ca.ErrTCGCSRVerificationFailed`
(`pkg/ca/errors.go:410`), not the
`ca:`-prefixed `pkg/xkms` sentinels in the table above — same underlying
`pkg/attestation` cause (`ErrKeyNotBound`/`ErrStaleEvidence`/
`ErrUnknownFormat`/`ErrBindingUnavailable`), different wrapper, because the
two carriers live in different packages (`pkg/ca` vs `pkg/xkms`). This TCG
carrier supplies no `ExpectedChallenge` — its certification is produced when
the IDevID is created, before a CA picks a challenge; freshness there comes
from credential activation and the quote instead
(`pkg/ca/tcg.go:584-587`).

## Versioning

Nothing here is versioned independently — these fields ride on `SignCSR`'s
own request/response shape and its own compatibility rules
([`../certificate-authority/api.md`](../certificate-authority/api.md)). The
attestation format vocabulary (`tpm2`, `yubikey-piv`,
`android-key-attestation`, `dice`) is additive: a new format needs a new
`formatProfile` entry in `pkg/attestation/invariants.go` and a config entry
in `attestation.formats`, not a wire-shape change.
