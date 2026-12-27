# Attestation Verifier — API

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-12-04

Transport shapes:
[`../key-management/api.md`](../key-management/api.md).

## Not a transport of its own

`pkg/attestation` has no REST route, gRPC method, QUIC handler or MCP tool
(its `appraisal` subpackage's signing-key and appraisal verbs do; see
[below](#repository-signing-keys) and
[the appraisal section](#endorsements-reference-values-and-quote-appraisal)).
It runs inside the handler for one existing capability — `SignCSR` — gating
whether that call succeeds, not exposing a new one. The route itself is
documented in [`../certificate-authority/api.md`](../certificate-authority/api.md):

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded | Auth |
|---|---|---|---|---|---|---|
| Sign CSR | `POST /api/v1/ca/sign-csr` | `SignCSR` | same as REST | **MISSING — docs/13** | `SignCSR` | `certs:generate` |

## The fields this feature reads on that request

`transport.SignCSRRequest` (`pkg/api/transport/types.go:1327-1333`) carries
four optional fields, present on every transport that reaches `SignCSR`
because they live on the shared request struct, not a REST-only body:

| Field | JSON | Meaning |
|---|---|---|
| `AttestationFormat` | `attestation_format` | wire format tag: `"tpm2"`, `"yubikey-piv"`, `"android-key-attestation"` |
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
what you sent" (`servicer_ca.go:306-318`).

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
parameter (`pkg/api/rest/wire/signing_key.go:16`–`:30`). The gRPC methods
are `pkg/api/grpc/proto/xkmsv1/xkms.proto:1020`–`:1047`. MCP routes them in
`pkg/api/mcp/server.go:556`–`:561`. The TypeScript SDK serves them as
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

The classes come from `apierrors.SigningKeySentinelClasses`
(`pkg/api/apierrors/tables.go:335`).

## Endorsements, reference values and quote appraisal

The appraisal verbs of `XKMSService` (`pkg/xkms/servicer_attestation.go`)
are served over REST, QUIC, MCP, gRPC, the Unix socket and the embedded transport. Routes are declared at
`pkg/api/rest/routes.go:518-530`, handled in
`pkg/api/rest/handlers_attestation_appraisal.go:73-128` and called through
`pkg/api/rest/wire/attestation_appraisal.go:53-178`. Every sdk/go `Client` carries them
(`transport.Client` embeds `AttestationAppraisalService`, re-exported at
`sdk/go/attestation_appraisal.go:38`). A write sent to a follower is answered
with the leader redirect before any other error.
QUIC rides the same REST wire client
(`pkg/api/transport/quic/transport_attestation_appraisal.go:26-32`). MCP
routes the tools in `pkg/api/mcp/server.go:572-579`, handles them in
`pkg/api/mcp/handlers_attestation_appraisal.go:36-113` and calls them from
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
classes (`pkg/api/mcp/handlers_attestation_appraisal.go:42-50`); a refused
evidence error's message starts with `EVIDENCE_REFUSED: `.

USB: a USB device holds no tenant endorsements or reference values, so each
of the 8 verbs returns `ErrNotSupported`
(`pkg/api/transport/usb/transport_attestation_appraisal.go:29-67`).

### Device evidence

The Verifier appraises quotes only. It does not appraise Android key
attestation chains or TPM EK certificates: no library method and no verb
does, and the `android-root` and `ek-root` endorsement kinds are stored for
the relying party's own use of `pkg/attestation` (`VerifyAndroidDeviceKey`,
which requires an allow-listed application).

### gRPC and the Unix socket

The gRPC RPCs are declared at `pkg/api/grpc/proto/xkmsv1/xkms.proto:1049-1089`,
each with a `qrdb.v1.permission` option equal to the Auth column above. The
`Service` serves them at `pkg/api/grpc/service_attestation_appraisal.go:83-197`
and classifies errors with the shared table below
(`pkg/api/grpc/service_attestation_appraisal.go:64-76`). The Unix socket
registers the same `Service` (`pkg/api/unix/grpc_server.go:337`). The gRPC and
Unix transports call the RPCs through `pbconv.AttestationAppraisalClient`
(`pkg/api/grpc/pbconv/attestation_appraisal.go:499`), from
`pkg/api/transport/grpc/transport_attestation_appraisal.go:27-110` and
`pkg/api/transport/unix/transport_attestation_appraisal.go:27-110`.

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
| MCP | "attestation evidence is over the MCP request limit", with the least size the request can have | refused by the MCP listener before a tool runs |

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
(`pkg/api/apierrors/tables.go:383-406`); REST, MCP and gRPC all classify
through `apierrors.AttestationAppraisalClassOf` (`pkg/api/apierrors/tables.go:411`).
A store failure is shown as the bare `ErrStoreUnavailable` and a signer
refusal without the bound key ID (`apierrors.AttestationAppraisalClientError`,
`pkg/api/apierrors/tables.go:420`).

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

## Error mapping

| Condition | Sentinel | HTTP-equivalent shape |
|---|---|---|
| no attestation anchors configured for any format | `ErrAttestationNotConfigured` | 400-class, `errs.Detail` |
| anchors configured, but not for the requested format | `ErrAttestationFormatNotConfigured` | 400-class |
| empty attestation chain | `ErrAttestationVerificationFailed` | 400-class |
| chain fails to parse, or fails structural/anchoring validation | `ErrAttestationVerificationFailed` (wrapping `VerifyChainAnchored`'s cause, e.g. `ErrNoTrustAnchors`/`ErrChainNotAnchored`) | 400-class |
| evidence does not bind to the CSR's key | `ErrAttestationKeyNotBound` (wraps `attestation.ErrKeyNotBound`) | 400-class |
| challenge does not match / format cannot carry one but got one (formats other than `dice`) | `ErrAttestationStale` (wraps `attestation.ErrStaleEvidence`) | 400-class |
| `dice`: the nonce does not match, or the request carries none | `ErrAttestationStale` (wraps `dice.ErrNonceMismatch` or `dice.ErrNonceRequired`) | 400-class |
| `dice`: the leaf carries no claims set | `ErrAttestationVerificationFailed` (wraps `dice.ErrUccsEvidenceNotFound`); `AllowUnboundAttestationFormats(true)` does not cover it | 400-class |
| format's binding mechanism cannot be checked with the evidence given | `ErrAttestationUnbindableFormat` (wraps `attestation.ErrBindingUnavailable`, unless `AllowUnboundAttestationFormats(true)` is set) | 400-class |
| a verifier registered with no trust anchors | `ErrAttestationVerifierInvalid` — refused at `SetAttestationVerifiers`, before any request can hit it | fatal at server startup, not a request-time error |

## A second route also calls this feature

`POST /api/v1/ca/tcg/sign-csr` (`SignTCGCSR`,
[`../certificate-authority/api.md`](../certificate-authority/api.md)) calls
`attestation.VerifyInvariants` too, for the TPM2 format specifically
(`pkg/ca/tcg.go:379-390`) — the TCG-CSR-IDEVID carrier and the generic
`SignCSR` carrier above both answer to the same gate, by design (see
[`architecture.md`](architecture.md)). Failures there surface as
`ca.ErrTCGCSRVerificationFailed` (`pkg/ca/errors.go:289`), not the
`ca:`-prefixed `pkg/xkms` sentinels in the table above — same underlying
`pkg/attestation` cause (`ErrKeyNotBound`/`ErrStaleEvidence`/
`ErrUnknownFormat`/`ErrBindingUnavailable`), different wrapper, because the
two routes live in different packages (`pkg/ca` vs `pkg/xkms`). This TCG
carrier supplies no `ExpectedChallenge` — its certification is produced when
the IDevID is created, before a CA picks a challenge; freshness there comes
from credential activation and the quote instead
(`pkg/ca/tcg.go:375-378`).

## Versioning

Nothing here is versioned independently — these fields ride on `SignCSR`'s
own request/response shape and its own compatibility rules
([`../certificate-authority/api.md`](../certificate-authority/api.md)). The
attestation format vocabulary (`tpm2`, `yubikey-piv`,
`android-key-attestation`) is additive: a new format needs a new
`formatProfile` entry in `pkg/attestation/invariants.go` and a config entry
in `attestation.formats`, not a wire-shape change.
