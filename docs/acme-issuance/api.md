# ACME Issuance — API

> **Status: NORMATIVE** · Feature: `acme-issuance` · Repo: `go-xkms` · Last verified: 2026-12-27

ACME is different from every other feature in this repo: **its wire format is
defined by RFC 8555, not by us.** The six-transport rule applies to go-xkms's
own control surfaces; the ACME protocol itself is HTTPS + JWS because that is
what the standard says and what every existing client speaks. Only the ACME
**admin** plane has other transports (see
[Transport adapters](#transport-adapters)).

## The RFC 8555 surface (REST / HTTPS)

Served under a configured base URI. The directory advertises the rest, so
clients only ever hard-code the directory URL.

| Object | Method + path | Auth |
|---|---|---|
| Directory | `GET /acme/directory` | public |
| New nonce | `HEAD /acme/new-nonce` (also `GET`) | public |
| New account | `POST /acme/new-account` | JWS, embedded JWK |
| Account | `POST /acme/account/{id}` | JWS, account key |
| Account orders | `POST /acme/orders/{id}` | JWS, account key |
| Key change | `POST /acme/key-change` | JWS, both keys |
| New order | `POST /acme/new-order` | JWS, account key |
| Order | `POST /acme/order/{id}` | JWS, account key |
| Finalize | `POST /acme/order/{id}/finalize` | JWS, account key |
| Device configuration (non-RFC 8555) | `POST /acme/order/{id}/device-configuration` | JWS, account key; payload `{"mac": "..."}`: 204 to a ready enroll-01 order whose device has a configuration, the template (`application/octet-stream`) once the order is valid, the `urn:go-xkms:acme:error:noDeviceConfiguration` problem (endorse-01) when it has none. xkmsd holds no configuration store yet, so it answers every device with that problem |
| Authorization | `POST /acme/authz/{id}` | JWS, account key |
| Challenge | `POST /acme/challenge/{id}` | JWS, account key |
| Certificate | `POST /acme/cert/{id}` | JWS, account key |
| Renewal information (RFC 9773) | `GET /acme/renewal-info/{certID}` | public |
| Revoke certificate | `POST /acme/revoke-cert` | JWS, account or certificate key |
| CA bundle | `GET /acme/ca-bundle` | public |
| Health | `GET /acme/health` | public |

`GET /acme/health` (non-RFC 8555) reports datastore readiness, circuit
breaker and graceful-degradation status. The standalone `TrustedCA` serves
the same document at `GET /health`, outside the ACME path.

- `checks` — the readiness checks run through the go-qrdb SDK health
  checker. xkmsd registers one, named `datastore`, for the datastore ACME
  state persists in. Each entry carries `name`, `status` (`healthy`,
  `unhealthy`, `degraded`), `message`, `latency` and, on failure, `error`.

The response then has two breaker sections:

- `breakers` — every *named* breaker registered on the server's
  `circuitbreaker.Manager` (`storage`, `kms`, `ct_submitter` when wired),
  keyed by name, each with state and failure/success counts. This is a
  small, fixed, operator-configured set.
- `target_groups` — a bounded summary per per-target breaker group
  (`http01`, `dns01`: one breaker per validation target, see
  go-xkms#1189/#1190), keyed by group name: `capacity`, `tracked`, `closed`,
  `half_open`, `open`, and `top_open` (at most 10 currently open target
  names). This never grows with the number of distinct validation targets a
  group has tracked, unlike `breakers`.

`healthy` (and the 200/503 status) reflects only `checks` and `breakers`: an
unhealthy datastore check or a named breaker that is open or half-open
answers 503. An open
per-target breaker in `target_groups` means one validation target is
failing, which is expected, isolated behavior, not evidence the server
itself is unhealthy. `degradation` additionally reports whether `GET
/acme/directory`/`GET /acme/ca-bundle` are currently serving cached
responses because CA-bundle storage access is unavailable. See
[`../acme-issuance/engineering.md`](engineering.md)#circuit-breakers-and-degradation
for what each breaker and group guards. A degraded `GET /acme/directory` or
`GET /acme/ca-bundle` response carries `Warning: 110 - "Response is stale"`.

The directory document is built in
`pkg/acme/server/handlers/directory.go` from the configured `baseRESTURI`. `xkmsd`
serves ACME on its own HTTPS listener (`acme.https_addr`), not under the REST
API's `/api/v1`, so the directory URL is `<acme.external_url>/acme/directory`.
A base that already ends in the ACME path yields doubled prefixes such as
`https://host/acme/acme/new-account`, because every directory URL is the base
plus `/acme/...` (`pkg/acme/server/handlers/directory.go:41-48`). The standalone `TrustedCA` takes
`baseRESTURI` from `acme.external_url`, and derives it from the listen address
when that is empty (`acmeclient.AdvertisedURL`): a wildcard bind advertises
`https://localhost:<port>`, a named bind advertises its name.

A new-order payload may carry the RFC 9773 `replaces` member. Its value is the
certificate identifier `GET /acme/renewal-info/{certID}` takes, for a
certificate this account was issued that the new order renews. The order
object then carries `replaces` in canonical form. Once one order replacing a
certificate is processing or valid, another new-order or finalize naming the
same certificate answers 409 `alreadyReplaced`.

### JWS algorithms

Every signed request must use one of `AllowedJOSEAlgorithms`
(`pkg/acme/server/types.go:25-36`): `RS256`, `RS384`, `RS512`, `PS256`,
`PS384`, `PS512`, `ES256`, `ES384`, `ES512`, `EdDSA`. Anything else fails to
parse. `parseFlattenedJWS` enforces the list
(`pkg/acme/server/handlers/service.go:1435`) on every signed request, on the
key-change inner JWS (`key_change.go:94`) and on tenant-scoped requests
(`tenant_auth.go:68`).

`POST-as-GET` is used throughout, per RFC 8555 §6.3: reads are POSTs with an
empty payload, signed by the account key. There are no unauthenticated reads of
account-scoped objects.

## Challenge types

| `type` | Validation the server performs | Source |
|---|---|---|
| `http-01` | fetches `http://<identifier>/.well-known/acme-challenge/<token>` | `pkg/acme/challenges/http-01` |
| `dns-01` | resolves `_acme-challenge.<identifier>` TXT | `pkg/acme/challenges/dns-01` |
| `device-attest-01` | verifies the attestation object the client POSTs to the challenge URL (`{"attObj": base64url(CBOR)}`); contacts nothing | `pkg/acme/challenges/device-attest-01` |
| `enroll-01` | `TPM2_MakeCredential` / `ActivateCredential` against a verified EK, from a TCG-CSR-IDEVID | `pkg/acme/challenges/enroll-01` |
| `endorse-01` | endorsement by an existing trusted party, with EAB, then `TPM2_MakeCredential` / `ActivateCredential` against the bound EK over two POSTs to the challenge URL (see [endorse-01 credential activation](#endorse-01-credential-activation)) | `pkg/acme/challenges/endorse-01`, `handlers/endorse_eab.go`, `handlers/endorse_activation.go` |

`enroll-01` and `endorse-01` are go-xkms extensions. A standard client never
selects them and is unaffected by their presence.

The server contacts `http-01` and `enroll-01` targets (and `endorse-01`'s)
only at a bare hostname or IP that does not resolve to a reserved address
(loopback, private, link-local, metadata), unless the operator set
`acme.challenges.allow_private_targets`. A failed challenge's `error` is a
fixed category -- `connection` with `detail` `"Challenge validation failed:
connection failed"`, `"... unexpected HTTP status"`, `"... response too
large"` or `"... redirect not permitted"`, or `incorrectResponse` with
`"Challenge validation failed"` / `"... invalid validation target"` -- never
the server's dial error, resolved address or the target's status code
(go-xkms#1172).

### endorse-01 credential activation

The CA issues an EK certificate only after the device proves that it holds
the EK's private half. The proof is a `TPM2_MakeCredential` challenge against
the EK, which only that TPM can answer with `TPM2_ActivateCredential` (TCG EK
Credential Profile v2.7 §2.2). endorse-01's identifier is the EK, not an
address, so the server never contacts the device. The exchange runs over two
JWS POSTs to the challenge URL:

1. `{"activationKey": base64url(TPMT_PUBLIC)}`: the TPM's activation key
   (`tpm2.CreateActivationKey`). The server builds the challenge against the
   EK the account's binding authorizes, never a key the payload names. It
   answers `200` with the challenge object, still `pending`, carrying
   `"ekActivation": {"challengeId", "credentialBlob", "encryptedSecret",
   "expires"}` (byte fields base64url).
2. `{"challengeId": ..., "secret": base64url(secret)}`: the secret the TPM
   recovered (`tpm2.AnswerCredentialChallenge`). The CA checks it for the
   account's tenant and mints a single-use token bound to the EK and that
   tenant. The token is recorded on the challenge, and the challenge becomes
   `valid`. Finalize spends the token on the EK certificate.

| Condition | Result |
|---|---|
| an empty payload (POST-as-GET) | a read: `200` with the challenge object, unchanged |
| begin and complete fields mixed, or a payload or activation key that does not decode | `malformed` (400); the challenge stays `pending` |
| a `challengeId` other than the one the begin step returned on this challenge | `malformed` (400); the challenge stays `pending` |
| a second begin step before the first activation expires | `malformed` (400); the first activation can still complete |
| a wrong secret, a missing `challengeId` or `secret`, or an activation that has expired | the challenge does not validate |
| too many pending activations for the tenant | `rateLimited` at the begin step |
| the token is for another EK or another tenant, or was already spent | the CA refuses issuance at finalize |

A pending activation is single use and expires after five minutes, and an
unspent token after ten.
`acmeclient.RequestEndorsementKeyCertificate` runs both steps through the
TPM module (`EKActivator`). A module that cannot answer a credential
challenge is refused (`ErrEKActivationUnsupported`) before the challenge is
answered.

### endorse-01 hardware evidence

An endorse-01 answer must also carry evidence from the device's hardware root
of trust. The challenge object in the authorization carries a `nonce`
(base64url, 16 bytes). The evidence covers that nonce, and the completing POST
carries it beside the activation fields:

```json
{
  "challengeId": "...",
  "secret": "...",
  "format": "<name of a registered evidence format>",
  "evidence": "<base64url payload of that format>",
  "key": "<the order's identifier, the EK>"
}
```

The server checks the evidence before it spends the activation. It accepts the
evidence only when all of these hold:

- the format is registered for the root purpose `hardware-root`, and the
  evidence verifies under a trusted root of that purpose, over this challenge's
  nonce;
- `key` is the order's identifier;
- the account's EAB names both the key (`deviceInfo.ekPublicKeyHash`) and the
  device the evidence proves (`deviceInfo.hardwareId`; `device_info.hardware_id`
  in the request that creates the EAB).

Any answer that carries evidence spends the nonce. A refused answer makes the
challenge `invalid`; the client starts a new order.

A tenant can opt out with the setting `waive_endorse_evidence`
([admin API](#endorse-01-evidence-waiver)). It is off by default:

| Account | Answer without evidence | Evidence that fails |
|---|---|---|
| of a tenant that did not opt out | refused | refused |
| of a tenant that opted out | the EAB, the EK activation and the approval decide | refused |
| without a tenant | refused; there is no setting that waives it | refused |
| of a tenant whose settings cannot be read | refused | refused |

The setting is read when the challenge is answered. An authorization that is
already `valid` keeps its result when the setting changes.

No hardware-root format ships in xkmsd yet. Until one does, an account can
complete endorse-01 on xkmsd only in a tenant that opted out.

`acmeclient.RequestEndorsementKeyCertificate` sends evidence when its request
sets `Evidence`, a function that returns the format's name and the payload for
a nonce.

The audit record of the challenge (`ENDORSEMENT_VERIFIED`) and of the
certificate say how the evidence stands. The certificate's record has
`hardware_evidence` `verified` with the `evidence_format`, or
`hardware_evidence` `not required`.

### endorse-01 finalize

An endorse-01 order's finalize CSR MUST carry the TPM's TCG manufacturer code
as tcg-at-tpmManufacturer (2.23.133.2.1) in a subjectAltName directoryName, in
the form `id:` and eight uppercase hexadecimal digits — the TPM's
`TPM_PT_MANUFACTURER` value. The CA records it in the issued EK certificate,
because a later `enroll-01` names the TPM by it (TCG DevID v1 r12 §8.1) and a
TPM that needs endorse-01 has no manufacturer EK certificate to supply it.
`acmeclient.RequestEndorsementKeyCertificate` reads it through
`TPMModule.TPMManufacturer` and fails before opening an order when the TPM
cannot report it.

| Condition | Problem |
|---|---|
| no manufacturer code in the CSR, or one not in the `id:XXXXXXXX` form | `badCSR` (400) |
| no TPM model and firmware version in the CSR (tcg-at-tpmModel and tcg-at-tpmVersion in a subjectAltName directoryName) | `badCSR` (400) |
| no TPM specification in the CSR (tcg-at-tpmSpecification extension) | `badCSR` (400) |
| the account's external account binding names a different `deviceInfo.tpmManufacturer` | `unauthorized` (401) |
| the account names a binding that does not exist or belongs to another account | `unauthorized` (401) |

Each is refused before the order moves to `processing`, so the order stays
`ready` and a corrected request can finalize it.

The code is the device's own assertion, carrying the same assurance as the EK
public key the order asserts. An operator who registers the device through an
EAB with `deviceInfo.tpmManufacturer` bounds it: the device may assert only
that code, whether or not EAB is required for endorse-01.

Credential activation proves that the device holds the EK. It does not
prove that the EK belongs to a genuine TPM, or to this account. The
External Account Binding decides which EK the account may certify:

| Condition | Problem |
|---|---|
| the account has no EAB of purpose `endorse-01` (EAB is required unless `acme.endorse_eab_required: false`) | `unauthorized` (401) at the challenge |
| the EAB names no EK (`deviceInfo.ekPublicKeyHash`, or the `endorse_device_id_meta_key` metadata) | `unauthorized` (401) at the challenge |
| the order's EK is not the one the EAB names | `unauthorized` (401) at the challenge |
| the order was validated by any attestation challenge but endorse-01 | `badCSR` (400) at finalize |

An endorse-01 authorization finalizes only as an EK certificate: a TCG-CSR-IDEVID
for such an order is `badCSR` (400). A TCG-CSR-IDEVID is likewise refused unless
enroll-01 validated the order and the CSR's endorsement key and IAK are the ones
that passed credential activation.

The EK certificate endorse-01 issues uses the `tcg-ek` profile: extended key
usage tcg-kp-EKCertificate (2.23.133.8.1) (`pkg/ca/profiles.go:566,646`), and
the TPM's permanent identifier as an otherName in the subjectAltName
(`pkg/ca/tcg.go:194`).

A host that keeps endorsement approvals (`RestService.endorsementApprovals`,
backed by `endorsement.ApprovalStore`; xkmsd wires one from its ACME
datastore, `cmd/xkmsd/acme.go` `EndorsementApprovals`) also requires an admin's approval. The device shows its endorsement request
(EK, MAC, nonce; `endorsement.Request.Encode`) as a QR code, an admin of the
account's tenant approves it through `POST /api/v1/tenants/{id}/endorsements`
([Admin API tenant routes](#admin-api-tenant-routes)), and the finalize payload
carries the same request as `endorsementRequest`. Finalize takes the approval
once and records the approving admin on the EK certificate
(`endorsement.OIDEndorser`), with the approval's basis: `endorsed`, or `tofu`
when the admin accepted the EK of a node it bootstraps trust-on-first-use
(`"basis": "tofu"` on the approve route, `endorsement.AcceptTOFU`). `acmeclient.RequestEndorsementKeyCertificate`
sends the request from `EnrollmentConfig.EndorsementRequest`, after refusing
(`malformed`, no order opened) one that does not parse or names another EK
than the TPM's; without one it sends only the CSR.

A host that embeds the tenant admin handlers can decide on each approval and
hear of it (`endorsement.ApprovalHooks`, set with
`TenantHandlers.WithEndorsementApprovalHooks`; `sdk/go/acme` exports it as
`ACMEEndorsementApprovalHooks`):

- `RegisterHook` adds a hook that is asked before the approval is stored, with
  the request (its `EKPublic` is the device's EK), the approver and the basis.
  `nil` allows. `endorsement.DenyApproval(reason)` denies: the approve route
  answers 403 with the problem type
  `urn:trusted-ca:error:endorsement-denied` and the reason. Any other error is
  a failed hook and answers 500. Hooks are asked in registration order, and
  the first that does not allow ends the approval with nothing stored.
- `RegisterObserver` adds a function that is told of an approval after it is
  stored: the approval (its `Principal` is the approver), the EK, and the
  device configuration the tenant holds for the device, `nil` when it holds
  none. `DeviceConfigurationErr` is set when the configuration could not be
  read. Nothing is sent for an approval that was not stored. An observer that
  panics is logged with its position, and the next one is told.

Each approval is recorded in the ACME audit trail as `ENDORSEMENT_APPROVED`,
with the approver as the actor, before it is stored. xkmsd hands the handlers
its ACME audit trail; a host that embeds them sets one with
`TenantHandlers.WithAuditLogger`. When the record cannot be
written, the route answers 500 and stores nothing. When the approval then
cannot be stored, or the EK already has one, a second record has the result
`failure` and the reason. When the store fails without telling whether it wrote
and the approval cannot be read back either, the route answers 500 and the
reason of that second record says that it is unknown whether the approval was
stored. The hooks are Go
functions of the host's process: the standalone xkmsd registers none, and it
keeps no device configurations yet (row `device-configuration`).

| Condition | Problem |
|---|---|
| no `endorsementRequest`, one that does not parse, or one for another EK | `malformed` (400) |
| no approval of the account's tenant for the order's EK | `unauthorized` (401) |
| the approval is for another MAC or nonce | `unauthorized` (401); the approval stays |

Each is refused before the CA is called, so the order stays `ready`.

### enroll-01 finalize

An enroll-01 order finalized with a TCG-CSR-IDEVID is signed by
`SignTCGCSRIDevID`, which issues two certificates
(`pkg/acme/server/handlers/order_finalize.go:2092-2124`). The certificate the
order then serves is one PEM bundle, in this order:

1. the IAK certificate, Common Name `ca.IAKCommonName` (`iak-` prefix,
   `pkg/ca/tcg.go:489,503`);
2. the IDevID certificate, Common Name `<model>-<serial>` from the CSR's
   `ProdModel` and `ProdSerial` (`order_finalize.go:1957`);
3. the issuing chain (`appendIssuingChain`). When the cluster CA that
   `raft_enrollment.cluster_ca_cn` names signed, the chain is that CA and its
   parents up to the root (`clusterIssuerPath`), read before the CA signs.

The parsed enrollment data goes to any `OrderFinalizeHooks` as
`TCGEnrollmentData`.

### device-attest-01 / permanent-identifier finalize

A `permanent-identifier` order finalized with a standard x509 CSR (rather
than a TCG-CSR-IDEVID) — `device-attest-01`, or `enroll-01` when the client
sends a standard CSR instead of a TCG-CSR-IDEVID — is matched against the
CSR's RFC 4043 `permanentIdentifier` otherName (OID `1.3.6.1.5.5.7.8.3`)
inside its `subjectAltName` extension. The Common Name is never consulted for
this identifier.

| Condition | Problem |
|---|---|
| the CSR has no `permanentIdentifier` otherName | `badCSR` (400) |
| the CSR carries more than one `permanentIdentifier` otherName, or an otherName of any other type | `badCSR` (400) |
| the otherName's value does not equal an identifier the order authorizes | `rejectedIdentifier` (403) |
| the CSR's DNS and IP SANs are not exactly the order's authorized `dns`/`ip` identifiers | `rejectedIdentifier` (403) |
| the CSR carries an email or URI SAN | `malformed` (400) |
| (device-attest-01 only) no validated `device-attest-01` challenge left an attestation record to bind against | `badCSR` (400) |
| (device-attest-01 only) the CSR's key is not the attested key | `badCSR` (400) |
| (device-attest-01 `dice` only) the CSR is not the device's possession request: not the template, a signature that does not verify, another key, another order's nonce, identifiers other than exactly the order's, claims or measurements other than the alias certificate's, or measurements other than the reference registered for the device | `badCSR` (400) |
| (device-attest-01 `dice` only) the attestation record carries no attested SPKI, or the CSR's SubjectPublicKeyInfo is not byte-equal to it | `badCSR` (400) |
| (device-attest-01 `dice` only) the device registry, queried again, no longer holds the device's record, or holds another key | `unauthorized` (401) |
| an authorization the order references is missing from storage | `serverInternal` (500) |

As with endorse-01, each is refused before the order moves to `processing`.

A `device-attest-01` finalize is refused unless the CSR's key is the key the
challenge attested: for the `tpm` format, the key in the statement's
`pubArea`, which the AIK in `x5c[0]` certified with TPM2_Certify over the key
authorization (WebAuthn Level 2 §8.3); for `dice`, the attested SPKI — the
DeviceID key the device's provisioning record vouched for at the challenge,
which the alias leaf must also carry. The attestation object is unchanged on the wire —
`fmt: "tpm"`, `attStmt: {ver, alg, x5c, sig, certInfo, pubArea}` — but
`certInfo` must be a TPM2_Certify, not a TPM2_Quote, and `extraData` must be
`TPMExtraData(alg, keyAuthorization)`. The check runs against the attestation
record `ChallengeHandler` persisted on the authorization's `device-attest-01`
challenge when it validated; a
permanent-identifier order with no such record is refused outright rather
than signed as an ordinary CSR. See
[engineering.md](engineering.md#device-attest-01-key-binding).

For `dice` the CSR must also be the device's **possession request**: the
fixed template (empty subject, P-256 key, one `extensionRequest` with a
critical `subjectAltName` naming `permanentIdentifier` = `hex(ueid)` and a
critical `tcg-dice-UCCS-evidence` carrying the alias certificate's claims
`{10: SHA-256(keyAuthorization), 256: ueid, 273: measurements}`, and also
`265` (eat_profile) and `266` (submods) when the alias certificate carries
them), signed by the attested key (`pkg/acme/challenges/device-attest-01/possession.go:40-77`,
checked by `VerifyPossessionCSR` at `possession.go:485`). A `dice` order therefore names
exactly one `permanent-identifier` and nothing else. The UCCS extension is
never copied onto the certificate. The request's key must also be the key the device
registry vouched for at the challenge, and finalize asks the registry again, so
a device withdrawn or re-keyed since its challenge is `unauthorized`.

A device or its host assembles that request through `sdk/go/acme`:
`BuildPossessionCRI(pub, claims, nonce)` returns the bytes to sign, the device
signs SHA-256 of them as a DER ECDSA signature, and
`AssemblePossessionCSR(cri, signature)` returns the DER CSR to finalize with.
`SignPossessionCSR(signer, claims, nonce)` does all three for a device
reachable as a `crypto.Signer`, and `DICENonce(keyAuthorization)` is the
nonce. Each is the `deviceattest01` value itself, as are `ParsePossessionCSR`,
`PossessionRequest` and the four sentinels the SDK exports
(`ErrPossessionCSRMalformed`, `ErrPossessionSignatureInvalid`,
`ErrPossessionSigningFailed`, `ErrPossessionMeasurementsShape`), so `errors.Is`
matches across the SDK (`sdk/go/acme/possession.go:29` `AssemblePossessionCSR`, `:32`
`BuildPossessionCRI`, `:35` `SignPossessionCSR`, `:38` `DICENonce`, `:41`
`PossessionRequest`, `:44` `ParsePossessionCSR`, `:47-56` the sentinels).

The challenge itself also refuses to validate unless the device identity the
evidence carries — the RFC 4043 `permanentIdentifier` otherName on the AIK
certificate for `tpm`, the hex-encoded TCG DICE `tcg-dice-Ueid` extension for
`dice` — equals the authorization's `permanent-identifier` value;
a mismatch is `unauthorized` (401) at the challenge, before
finalize is ever reached. A `dice` challenge is also `unauthorized` unless the
server's device registry holds a provisioning record for the device's UEID that
vouches for the alias certificate's key; a server with no registry, which
includes a stock `xkmsd`, refuses every `dice` attestation. See
[engineering.md](engineering.md#device-attest-01-key-binding).

`endorse-01` is the one exception: its permanent identifier is the EK public
key being certified, authorized when the endorse-01 challenge itself was
validated, so its finalize CSR is never checked against the order's
permanent identifier — only its DNS/IP SANs are.

## Transport adapters

xkmsd serves the RFC 8555 surface on its own ACME listener
(`acme.https_addr`, `pkg/config/acme.go:106`; `cmd/xkmsd/acme.go:471`). No
other transport carries the ACME protocol: `ACMEAdapter`
(`pkg/acme/api/adapter.go:184-198`) is an interface with no implementation.
The transports below carry the **admin** plane only.
`TestUnifiedAPIServer_E2E_RESTThroughEmbeddedNode` (`pkg/server/unified_api_e2e_test.go`)
proves each xkmsd row: an anonymous caller is refused, a session without the
permission is denied, and an admin session is served.

| Transport | Admin plane in xkmsd | Admin plane in `MultiProtocolServer` | Client adapter |
|---|---|---|---|
| **rest** | `/admin` and `/api/v1/tenants` on the unified mTLS listener (`cmd/xkmsd/admin.go:71`, `:91-106`) | `:8443` (`pkg/acme/api/server/server.go:50`) | `pkg/acme/api/rest` |
| **grpc** | `trustedca.admin.v1.AdminService` on the unified mTLS listener, each RPC authorized by its `qrdb.v1.permission` option (`pkg/apimodule/admin_module.go:232`) | `:9443` (`server.go:51`), plus the Unix socket `/run/trusted-ca-grpc.sock`, mode 0660 (`server.go:54`, `:56`) | `pkg/acme/api/grpc` |
| **quic** | the `/admin` and `/api/v1/tenants` routes over HTTP/3 on the unified REST port: the node's REST server runs an HTTP/3 listener beside TCP with the same handler and chain and advertises it via `Alt-Svc`, unless `rest.http3: false` makes the port TCP only (`pkg/server/qrdb_node.go:95`, `:177`). xkmsd does not enable qrdb's native QUIC frame protocol, so the `AdminService` is not projected onto it | `:9444` over HTTP/3, disabled without TLS (`server.go:52`, `:1011`) | `pkg/acme/api/quic` |
| **mcp** | one MCP tool per `AdminService` RPC on the unified mTLS listener, which go-qrdb derives from the gRPC service (`pkg/apimodule/admin_module.go:232`), each tool authorized by its RPC's `qrdb.v1.permission` option | `:9445`, plus `POST /mcp` on the REST router (`server.go:53`, `:702`) | `pkg/acme/api/mcp`; it still speaks JSON-RPC to `MultiProtocolServer`'s `/mcp` and does not reach the unified listener's tools yet |
| **unix** | `trustedca.admin.v1.AdminService` over gRPC on the node's TLS Unix socket (`unix.socket_path`) when `protocols.unix` is on (`pkg/server/qrdb_node.go:100-104`): the node registers the module's gRPC services on that listener too (`pkg/apimodule/admin_module.go:232`), behind the same authentication chain and per-RPC permissions | HTTP over `/run/trusted-ca-rest.sock`, mode 0660, with no TLS: access is controlled only by filesystem permissions (`server.go:55`, `:57`, `:974-1000`) | — |
| **embedded** | `pkg/acme/client` in-process; first-node issuance goes straight to `TrustedCA` without ACME | — | `pkg/acme/client` |

The client adapters implement `AdminAdapter` (`adapter.go:164-179`).
`MultiProtocolServer` (`pkg/acme/api/server`) is a library server. xkmsd does
not start it; only the multi-protocol integration tests import it. REST, QUIC,
MCP and HTTP-over-Unix all serve the single router that `buildRouter` builds
(`server.go:672`). It holds:

- the admin and tenant routes;
- `GET /health`, unauthenticated, answering `{"status":"healthy"}`
  (`:692`);
- `POST /mcp`;
- Swagger;
- the admin web UI.

### Authorization on the library server

Callers must always authenticate. Permissions are checked only when
`ServerConfig.Authorizer` is set; with it nil, every authenticated caller is
allowed (`server.go:111-121`, `pkg/acme/admin/authz.go:56-60`).

- **gRPC over TCP** chains three interceptors: peer credentials, mTLS
  identity and authorization (`server.go:862-866`). Each `AdminService`
  RPC declares its qrdb permission with the `(qrdb.v1.permission)` method
  option in `api/proto/admin.proto`; `adminRPCPermissions`
  (`pkg/acme/api/server/interceptor_authz.go:47`) reads them from the
  generated descriptor. A method that declares none is refused with
  `PermissionDenied` (`ErrOperationUnmapped`, `:133-137`).
- **gRPC over the Unix socket** has no TLS. The caller is identified by
  `SO_PEERCRED`, and on platforms without it the socket refuses to start
  (`server.go:898-912`). `RoleMapping` turns the peer's credentials into
  go-qrdb system role IDs (`qrdbsdk.SystemRoleID`, `role_mapper.go:36-54`,
  `:77-104`). `DefaultRoleMapping` grants `admin` to UID 0 and GID 0, and
  `operator` to GIDs 10 and 80 (`:62-68`). A peer that matches no rule gets
  no role and is denied (`:31-35`).
- **MCP** has 28 methods (`server.go`): `admin.getStatus`, `admin.getStats`;
  `admin.listCertificates`, `admin.getCertificate`,
  `admin.revokeCertificate`; `admin.listAccounts`, `admin.getAccount`,
  `admin.disableAccount`; `admin.{create,get,update,delete}Tenant`,
  `admin.updateTenantStatus`, `admin.listTenants`; `admin.createEAB`,
  `admin.getEAB`, `admin.deleteEAB`, `admin.listEABs`;
  `admin.{create,get,update,delete}Role`, `admin.listRoles`;
  `admin.{create,get,update,delete}User`, `admin.listUsers`. The two order
  RPCs, `ListOrders` and `GetOrder`, have no MCP method. Each names the `AdminService`
  RPC it mirrors and requires that RPC's permission, so gRPC and MCP need the
  same grant; `MCPToolPermissions` (`mcp_authz.go:30-38`) reports them in
  go-qrdb's `ModuleMCPToolPermissioner` contract. A method that can be
  dispatched but whose RPC declares no permission is denied
  (`mcp_authz.go:49-63`).

MCP answers with these JSON-RPC error codes (`server.go:1154-1220`):

| Code | Meaning |
|---|---|
| `-32700` | parse error |
| `-32600` | invalid request |
| `-32002` | unauthorized |
| `-32003` | forbidden |
| `-32001` | not found |
| `-32602` | invalid params: a parameter is missing or of the wrong type, or the tenant status is unknown |
| `-32004` | conflict: the tenant status change is not allowed |
| `-32603` | internal error; the detail is withheld |

The gRPC service is `trustedca.admin.v1.AdminService` (`api/proto/admin.proto`),
with unary RPCs only.

### Interactive documentation (Swagger UI)

`pkg/acme/api/swagger` embeds both OpenAPI specs (`acme-api.yaml`,
`admin-api.yaml`) and a vendored copy of `swagger-ui-dist`, with no CDN and no
external fetch at runtime. Only `MultiProtocolServer` mounts it
(`server.go:714`, default spec `admin-api`). xkmsd does not serve it.

| Path | Serves |
|---|---|
| `GET /docs` | Swagger UI; `?spec=acme-api` or `?spec=admin-api` selects which spec renders |
| `GET /openapi/acme-api.yaml` | the RFC 8555 surface documented above |
| `GET /openapi/admin-api.yaml` | the `pkg/acme/admin` control-plane surface |

`/docs` and `/openapi/*` are **not public**. They require the same admin
authentication and `admin:capabilities` qrdb grant as `GET /admin/algorithms`.
The specs list every admin route, parameter and permission, so serving them to
unauthenticated callers would hand out a list of targets.

The Swagger UI page sets a strict `Content-Security-Policy` (`script-src
'self'`, no `unsafe-eval`, no `unsafe-inline` scripts). Every script it loads
is same-origin and vendored at build time.

## The xkms control-plane view of ACME

Separately from the RFC surface, the ACME server's **administration** is
reachable through `pkg/acme/admin` (accounts, certificates, orders, EAB,
tenants, roles, users, CA status/stats, audit, algorithms). That plane is not
RFC 8555 and is not documented as if it were; it follows the repo's normal
authenticated-API conventions. The SDK surface is `sdk/go/acme/client/admin`;
the CLI surface is `xkmsctl acme` ([`cli.md`](cli.md#xkmsctl-acme-admin)).

Authorization is qrdb RBAC, resolved per route by `PermissionGate`. On
xkmsd's unified mTLS listener the caller is the qrdb user its client
certificate is bound to (SPKI thumbprint), looked up in the tenant the
certificate names (its tenant SPIFFE SAN in the deployment's trust domain,
else its first OU, else the system tenant), with that user's roles. The OU
names only the tenant and never grants a role. A missing certificate, a
certificate bound to no user in that tenant, a user of another tenant, or a
SPIFFE SAN from another trust domain is answered `401`; a user holding no
role that carries the route's permission is answered `403`. The admin gRPC
service resolves the caller the same way, through the same handler
(`cmd/xkmsd/admin.go:217-218`, `pkg/acme/admin/auth_mtls.go:139-157`; see
[`engineering.md`](engineering.md#invariants)).

### Admin API response contract

Every admin operation — tenants, tenant CA hierarchy, EAB, roles, users,
certificates, accounts, orders, status/stats, audit, algorithms —
follows one contract, with no success/error envelope: a single-resource
operation's success body is the resource itself; a paginated list operation's
success body is `{items, total, page, per_page}`; a mutation with nothing
else to report succeeds with `{message}`. Every error, on every operation and
at every layer (handler validation, service errors, and `PermissionGate`'s
own 401/403), is an RFC 7807 `application/problem+json` body
(`{type, title, detail, status}`). `admin-api.yaml`
(`pkg/acme/api/swagger/openapi/admin-api.yaml`) documents exactly this for
every operation — there is no second copy of this document anywhere in the
tree to drift from it.

### Admin API routes

`admin.Routes()` (`pkg/acme/admin/routes.go:152-183`) declares these routes
under `/admin`, each with its own qrdb permission. The unified server mounts
each through qrdb's `Handle` (`pkg/apimodule/admin_module.go:188-193`); a
standalone host gates each with `PermissionGate` (`Handlers.RegisterRoutes`,
`pkg/acme/admin/handlers.go:100`):

| Route | Method | Permission |
|---|---|---|
| `/admin/certificates` | `GET` | `certs:list` |
| `/admin/certificates/expiring` | `GET` | `certs:list` |
| `/admin/certificates/{serial}` | `GET` | `certs:read` |
| `/admin/certificates/{serial}/revoke` | `POST` | `certs:revoke` |
| `/admin/accounts` | `GET` | `acme_accounts:list` |
| `/admin/accounts/{id}` | `GET` / `DELETE` | `acme_accounts:read` / `acme_accounts:disable` |
| `/admin/orders` | `GET` | `acme_orders:list` |
| `/admin/orders/{id}` | `GET` | `acme_orders:read` |
| `/admin/audit` | `GET` | `audit:read` |
| `/admin/status`, `/admin/stats` | `GET` | `admin:status` |
| `/admin/algorithms` | `GET` | `admin:capabilities` |

Query parameters, with defaults in parentheses:

| Route | Parameters | Source |
|---|---|---|
| `/admin/certificates` | `page` (1), `per_page` (20), `status`, `subject`, `expires_days` | `handlers.go:121-129` |
| `/admin/certificates/expiring` | `days` (30), `page`, `per_page` | `handlers.go:204-206` |
| `/admin/accounts` | `page`, `per_page`, `status` | `handlers.go:230-234` |
| `/admin/orders` | `page`, `per_page`, `status`, `account_id` | `handlers.go:311-317` |
| `/admin/orders/{id}` | `account_id`, required; `400` without it | `handlers.go:351-355` |
| `/admin/audit` | see [audit-log/api.md](../audit-log/api.md#acme-audit-trail) | `handlers.go:464-496` |
| `/api/v1/tenants/{id}/eab` | `page`, `per_page`, `status`, `purpose` | `tenant_handlers.go:633-638` |
| `/api/v1/tenants/{id}/roles`, `/users` | `page`, `page_size` (20) | `parsePagination`, `tenant_handlers.go:944-958` |

The service caps `per_page` at 100 (`pkg/acme/admin/service.go:90-95`,
`tenant_service.go:927-932`). `CreateTenant` refuses a tenant
without an `id` (`tenant_service.go:294-296`). `POST .../eab` returns the
`mac_key` once (`CreateEABResponse`, `types.go:572-577`). Later reads never
include it (`EABInfo`, `types.go:535-548`).

xkmsd builds its admin handlers without an audit querier
(`cmd/xkmsd/admin.go:207`), so on xkmsd `GET /admin/audit` answers `501`
(`handlers.go:425-430`).

### Admin API tenant binding responses

Passing `PermissionGate` is not enough to act on a tenant, role, user,
account or certificate a request names (go-xkms#1225; the contract is in
[`engineering.md`](engineering.md#invariants)). A tenant-scoped caller gets
**the answer a missing resource gets**, never a denial that confirms the
resource exists; a platform (system-tenant) caller keeps its cross-tenant
reach.

| Request by a tenant-scoped caller | REST | gRPC | Site |
|---|---|---|---|
| any `/api/v1/tenants/{id}/...` route naming another tenant | `404`, detail `Tenant not found` — the body a missing tenant gets | `NotFound` | `checkTenantAccess`, `pkg/acme/admin/tenant_handlers.go:92`; service `admitTenant`, `pkg/acme/admin/tenant_binding.go:106` |
| a role or user of another tenant under its own `{id}` (every caller, the platform included) | `404`, `Role not found` / `User not found` | `NotFound` | `tenantRole` / `tenantUser`, `pkg/acme/admin/tenant_service.go:2279`, `:2376` |
| `GET /api/v1/tenants/` (core REST API) | `200`, its own tenant only | same | `XKMSService.ListTenantDetails`, `pkg/xkms/servicer_tenant.go:257`; gRPC `ListTenants`, `pkg/acme/admin/tenant_service.go:919` |
| `POST /api/v1/tenants/` (core REST API) | `403`, `Access denied: insufficient permissions` | `PermissionDenied` | `TenantGate.Require`, `pkg/api/rest/rbac_middleware.go:127`; gRPC `CreateTenant`, `pkg/acme/admin/tenant_service.go:291` |
| `GET /admin/audit` | `403`, the gate's own `Access denied: insufficient permissions` body | `PermissionDenied` | `qrdbsdk.IdentityIsSystemTenant`, `pkg/acme/admin/handlers.go:420` |
| `/admin/certificates*`, `/admin/accounts*`, `/admin/orders*`, `/admin/stats` | only its tenant's accounts and the certificates their orders were issued; anything else is `404` on get/revoke/disable, absent from lists | `NotFound` / absent | `pkg/acme/admin/service.go:574-735` |

gRPC maps these through `convertAdminErrorToGRPC`
(`pkg/acme/api/server/grpc_service.go:699`): the refusals unwrap to
`ErrTenantNotFound`, `ErrRoleNotFound`, `ErrUserNotFound`,
`ErrAccountNotFound`, `ErrOrderNotFound`, `ErrCertificateNotFound`
(`IsNotFoundError`, `pkg/acme/admin/types.go:66`) or `ErrForbidden`
(`IsUnauthorizedError`).

### Admin API tenant routes

The ACME admin plane's tenant routes (`tenantRoutes`,
`pkg/acme/admin/routes.go:186`, part of `admin.Routes()`) are distinct from the key-management
tenant routes in [`../multi-tenancy/api.md`](../multi-tenancy/api.md): these
carry the ACME tenant's CA hierarchy, settings and EABs
([`engineering.md`](engineering.md#acme-tenant-ca-hierarchy)). Each route is
declared with its own qrdb permission. The tenant lifecycle rows
are gated by the reach of the call (`gate.WrapTenant`,
`pkg/acme/admin/authz.go`): within the caller's own tenant the self-scoped
`tenants:*` grant, beyond it qrdb's cross-scope `qrdbsdk.PermissionTenants*Cross`
grant, which only a system-tenant caller (the platform Admin) can exercise. For
a tenant-scoped caller, naming any other tenant is answered `404 Tenant not
found`, exactly as a missing tenant is (go-xkms#1225). The core REST API serves
create, list, get and delete of a tenant; see
[`../multi-tenancy/api.md`](../multi-tenancy/api.md). On the unified server the tenant lifecycle
rows are mounted identity-gated (`Route.SelfPermission`) and the admin router
applies the reach gate (`RegisterAuthorizedRoutes`); a standalone host applies
it route by route (`RegisterRoutes`):

| Route | Method | Permission (own tenant / other tenant) |
|---|---|---|
| `/api/v1/tenants/{id}` | `PUT` | `tenants:update`, or `tenants:update:cross` |
| `/api/v1/tenants/{id}/status` | `PUT` | `tenants:update`, or `tenants:update:cross` |
| `/api/v1/tenants/{id}/root-ca` | `POST` | `ca:create` |
| `/api/v1/tenants/{id}/intermediate-cas` | `GET` / `POST` | `ca:list` / `ca:create` |
| `/api/v1/tenants/{id}/intermediate-cas/{caid}` | `GET` | `ca:read` |
| `/api/v1/tenants/{id}/intermediate-cas/{caid}/status` | `PUT` | `ca:update` |
| `/api/v1/tenants/{id}/default-intermediate-ca` | `PUT` | `ca:update` |
| `/api/v1/tenants/{id}/ca-status` | `GET` | `ca:read` |
| `/api/v1/tenants/{id}/eab` | `GET` / `POST` | `acme_eab:list` / `acme_eab:create` |
| `/api/v1/tenants/{id}/eab/{kid}` | `GET` / `DELETE` | `acme_eab:read` / `acme_eab:delete` |
| `/api/v1/tenants/{id}/endorsements` | `POST` | `acme_endorsements:approve` |
| `/api/v1/tenants/{id}/device-configurations`, `/device-configurations/{configId}` | `POST` / `DELETE` | `acme_device_configurations:configure` |
| `/api/v1/tenants/{id}/roles`, `/roles/{roleID}` | CRUD | `roles:*` |
| `/api/v1/tenants/{id}/users`, `/users/{userID}` | CRUD | `users:*` |

`AdminService.ListTenants`, the RPC and MCP form of `GET /api/v1/tenants/`, asks
a tenant-scoped caller for `tenants:list` on every listener. For a system-tenant
caller the listeners differ:

| Listener | Permission of a system-tenant caller |
|---|---|
| the unified xkmsd REST API; the standalone ACME admin server's gRPC and MCP, when its authorizer is backed by an RBAC client (see [Authorization on the library server](#authorization-on-the-library-server)) | `tenants:list:cross` |
| the unified xkmsd gRPC (TCP and Unix socket) and MCP | `tenants:list` and `tenants:list:cross` |

The standalone ACME admin server has no REST route that lists tenants.

On the unified gRPC and MCP listeners, `AdminService.ListTenants` is
authorized by the permission its protobuf method declares, `tenants:list`,
before the service checks `tenants:list:cross`. A custom system-tenant role
that calls `AdminService.ListTenants` on every listener therefore needs both
permissions; one that holds only `tenants:list:cross` is refused
`AdminService.ListTenants` on the unified gRPC and MCP listeners. For
`AdminService.ListTenants` the difference is kept on purpose: the unified
listeners only refuse more, and removing it would either weaken what
`AdminService.ListTenants` declares or revoke access to it that such roles
have on the standalone server.

Resource names are `pkg/auth/permissions.go:67,190,202,359`.
`acme_endorsements:approve` is the endorse permission: who may approve a
device's endorsement request, or accept a bootstrapped node's EK TOFU, so
that the issued EK certificate names them. go-qrdb has no endorse permission,
so xkms registers this one in go-qrdb's IAM registry (`pkg/apimodule`
`endorsementPermissions`), self-scoped, and grants it to Admin; Owner holds it
through registration and no other built-in role does. A deployment that wants
an endorse-only principal creates a qrdb role holding just that permission.
`acme_eab:create` mints account bindings and does not reach the approve
route.
`acme_endorsements:waive_evidence` is the permission to change
`waive_endorse_evidence` (see [below](#endorse-01-evidence-waiver)). It is
registered the same way, self-scoped and granted to Admin; Owner holds it
through registration and no other built-in role does.
`acme_device_configurations:configure` is the configure-devices permission
(#2615): who may define (`POST`, body `mac`, `ek_public_key` (base64 PKIX DER)
or `ek_sha256` (hex), and `template` (base64, at most 4 MiB)) or delete a
device configuration, the template a device downloads over enroll-01 once
its EK and MAC match. go-qrdb has no configure-devices permission, so xkms
registers this one the same way (`pkg/apimodule`
`deviceConfigurationPermissions`), self-scoped, granted to Admin; Owner holds
it through registration and no other built-in role does. A configuration of
another tenant is not found; a host with no configuration store answers 501.

#### endorse-01 evidence waiver

`waive_endorse_evidence` in the tenant's `settings` is a boolean, `false` by
default. `true` lets the tenant's accounts complete endorse-01 without
[hardware evidence](#endorse-01-hardware-evidence). It applies to that tenant
only.

- Whoever creates or updates a tenant and changes the value also needs
  `acme_endorsements:waive_evidence`. Without it the whole request is answered
  403 and nothing is changed.
- An update that leaves the field out keeps the stored value. The other fields
  of `settings` have no such rule: an update that sends `settings` replaces
  them all.
- Each change is recorded in the ACME audit trail as `EVIDENCE_WAIVER_CHANGED`,
  with the caller as the actor and `old_value` and `new_value` in the details,
  before it is stored. A change that cannot be recorded is not made. When the
  change is then not stored, a second record has the result `failure`.

Request bodies (`pkg/acme/admin/types.go`):

| Request | Fields |
|---|---|
| `CreateTenantRequest` (`:367`) | `id`, `name`, `settings` (`TenantSettingsInfo`, `:350`: `max_certificates`, `max_accounts`, `allowed_key_algorithms`, `allowed_challenge_types`, `certificate_validity_days`, `require_eab`, `allow_endorse_01`, `allow_enroll_01`, `waive_endorse_evidence`, `compliance_config`) |
| `UpdateTenantStatusRequest` (`:385`) | `status` |
| `CreateTenantRootCARequest` (`:390`) | `common_name`, `key_algorithm`, `validity_years` |
| `CreateTenantIntermediateCARequest` (`:397`) | `common_name`, `parent_type` (`global` or `tenant`), `purpose`, `key_algorithm`, `validity_years`, `set_as_default` |
| `CreateEABRequest` | `purpose` — `account-binding` (the default), `endorse-01` or `enroll-01`; anything else is `400` (`tenant_handlers.go:531-541`). An `endorse-01` EAB without `device_info` is accepted with a logged warning (`:544-546`), but endorse-01 then refuses it at the challenge because it names no EK (see [endorse-01 finalize](#endorse-01-finalize)). |
| `ApproveEndorsementRequest` (`tenant_endorsement.go`) | `request`, the endorsement request the device shows, and `basis`: `endorsed` (the default) or `tofu`, for the EK of a node the caller bootstraps, accepted trust-on-first-use. The caller is recorded as the endorser (or, with `tofu`, as the admin who accepted the EK) of the tenant the route reaches; the answer is `201` with `tenant`, `principal`, `ek_sha256`, `mac`, `basis`, `approved_at`. A request that does not parse, or another `basis`, is `400`, an EK that already has an approval waiting is `409`, and a host with no approval store answers `501`. |

```bash
curl --cert admin.pem --key admin.key \
  -H "Content-Type: application/json" \
  -d '{"common_name": "Example Corp TPM Endorsement CA",
       "parent_type": "global", "key_algorithm": "ECDSA",
       "validity_years": 10, "purpose": "tpm-endorsement"}' \
  https://kms.example.com/api/v1/tenants/example-corp/intermediate-cas
```

`key_algorithm` names an algorithm family, not a curve or size: `RSA` (also
the empty default), `ECDSA`/`EC` or `Ed25519`, in the case variants
`parseKeyAlgorithm` lists; anything else, `EC-P384` included, is refused as
malformed (`pkg/acme/admin/tenant_service.go:2404-2415`).

## Go SDK packages

`sdk/go/acme` is the client; its README is
[`sdk/go/acme/README.md`](../../sdk/go/acme/README.md). `trustedca.NewClient`
returns one client per ACME resource, so most callers never import the
per-resource packages. An `http://` or `https://` address selects REST; any
other address needs a transport option (`WithREST`, `WithQUIC`, `WithUnix`,
`WithMCP` or `WithEmbedded`), because the default is gRPC and `NewClient`
refuses gRPC: ACME is HTTP with JWS, and gRPC serves the Admin API only.

| Package | Purpose | Constructors and main types |
|---|---|---|
| `sdk/go/acme/client/{account,authorization,certificate,challenge,directory,nonce,order}` | One RFC 8555 resource each | `NewClient`, `Client` |
| `sdk/go/acme/workflow` | The whole flow: register, order, solve challenges, finalize, download, revoke | `NewWorkflow`, `Workflow`, `ChallengeHandler`, `ChallengeHandlerFunc`, `RegisterRequest`, `CertificateRequest`, `RevokeRequest`, `WithPollInterval`, `WithPollTimeout` |
| `sdk/go/acme/errors` | Typed errors | `CAError`, `ACMEError`, `ErrorCode`, `AsACMEError`, `IsRetryable`, `IsACMEBadNonce`, `IsACMERateLimited` |
| `sdk/go/acme/transport` | Transport configuration, with `embedded`, `grpc`, `mcp`, `quic`, `rest` and `unix` below it | `Transport`, `Factory`, `Config`, `TLSConfig`, `ParseAddress`, `LoadTLSConfig` |

## Response schemas

RFC 8555 defines every protocol object; the Go types are `pkg/acme/entities`.
Errors are RFC 7807 problem documents with `urn:ietf:params:acme:error:*` types
— the mapping table is in [`engineering.md`](engineering.md) §Error semantics.

## Status codes

| Situation | Status |
|---|---|
| object returned | 200 |
| object created (account, order) | 201 |
| nonce issued (`HEAD /acme/new-nonce`) | 200 with `Replay-Nonce` |
| nonce issued (`GET /acme/new-nonce`) | 204 with `Replay-Nonce` |
| order still processing | 200, without `Retry-After`; the client chooses its poll interval |
| renewal information | 200 with `Retry-After` |
| problem document | 4xx/5xx per the error table |
| rate limited (xkmsd whenever `acme.rate_limit` is enabled, via `acmeserver.NewClientRateLimiterMiddleware` at `cmd/xkmsd/acme.go:367`; the standalone `TrustedCA` too; see [engineering.md](engineering.md) §Invariants) | 429 with `Retry-After` |
| request body larger than 256 KiB (`server.MaxRequestBodySize`, `pkg/acme/server/request_body.go:38`) | 413, `malformed` problem |
| nonce missing, unknown or already used, on every signed endpoint | 400, `badNonce` problem with a fresh `Replay-Nonce` |
| request signed by an account that does not exist, and new-account with `onlyReturnExisting` for an unknown key | 400, `accountDoesNotExist` problem |
| request signed by a deactivated account | 401, `unauthorized` problem |
| order, authorization, challenge or certificate that does not exist | 400, `malformed` problem |
| renewal information for a certificate that does not exist | 404, `malformed` problem |
| method the resource does not answer | 405, `malformed` problem; xkmsd names the methods in `Allow` |
| revoke-cert for a certificate that is already revoked | 400, `alreadyRevoked` problem |
| revoke-cert whose audit event could not be recorded; the certificate is revoked, and a retry records the event and gets `alreadyRevoked` | 500, `serverInternal` problem |
| stored account key that cannot be decoded; the server logs the cause | 500, `serverInternal` problem |
| refusal that needs a fresh `Replay-Nonce` when the server cannot mint one | 500, `serverInternal` problem without a nonce |
| record that the store could not read; the server logs the cause | 500, `serverInternal` problem |
| new-order without identifiers, or with a `notBefore` or `notAfter` member, also an empty or null one (the certificate profile sets the validity) | 400, `malformed` problem |
| new-order with more than 100 identifiers (`pkg/acme/server/handlers/new_order.go:38`) | 400, `malformed` problem |
| new-order `replaces` (RFC 9773) malformed, not this account's certificate, or sharing no identifier with it | 400, `malformed` problem |
| new-order or finalize whose `replaces` certificate another order already replaces | 409, `alreadyReplaced` problem |

Every refusal is an `application/problem+json` document. A successful answer to
a signed request carries a fresh `Replay-Nonce` header, and so does the refusal
of a request that could not be authenticated; a client that got `badNonce`
retries with the nonce of that answer. The device-configuration route sends a
nonce on its other problem documents too. Another refusal may carry no nonce: a
client that holds no unused nonce then fetches one from `/acme/new-nonce` before
its next POST.

The answer to new-nonce, and each answer that returns an account, an order, an
orders list, an authorization or a challenge, carries
`Link: <directory>;rel="index"` (RFC 8555 §7.1).

## Pagination

`POST /acme/orders/{id}` answers with the URLs of all orders of the account
that signed the request, in one `orders` array. It is not paginated: the
answer carries no `Link: rel="next"` (`OrdersListHandler`,
`pkg/acme/server/handlers/orders_list.go:27`). Admin-plane
list pagination is under [Admin API routes](#admin-api-routes).

## Versioning and deprecation

RFC 8555 has no protocol version negotiation; the directory *is* the version
contract. Adding a challenge type is additive and safe — clients select only
what they understand. Removing one is breaking.

The directory does not list challenge types. A client sees the go-xkms
extensions (`enroll-01`, `endorse-01`) only among the `challenges` of an
authorization, and a standard client ignores them. The directory's `meta`
carries the terms of service, website, CAA identities, whether an external
account binding is required, and the certificate `profiles` an order may name
(`pkg/acme/server/handlers/directory.go:49-55`).
