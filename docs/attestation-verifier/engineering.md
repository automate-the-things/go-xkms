# Attestation Verifier — Engineering Contract

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-12-27

## Exported surface

`pkg/attestation` (root package, not its `android`/`peer`/`truststore`
subpackages — see [`architecture.md`](architecture.md)):

| Symbol | Kind | Where |
|---|---|---|
| `Verifier` | type | `verifier.go:53` |
| `NewVerifier(trustedRoots []*x509.Certificate, opts ...VerifierOption) *Verifier` | func | `verifier.go:81` |
| `(*Verifier).Verify(stmt, opts) (*Result, error)` | method | `verifier.go:103` |
| `(*Verifier).TrustAnchorCount() int` | method | `verifier.go:221` |
| `(*Verifier).VerifyChain(stmt, opts) error` | method | `verifier.go:292` |
| `(*Verifier).VerifyChainAnchored(stmt, opts) error` | method | `verifier.go:354` |
| `(*Verifier).VerifySignature(stmt, opts) error` | method | `verifier.go:550` |
| `AttestationStatement` | type | `types.go:48` |
| `(*AttestationStatement).String() string` | method | `types.go:276` |
| `(*AttestationStatement).Validate() error` | method | `types.go:289` |
| `(*AttestationStatement).Hash() ([]byte, error)` | method | `verifier.go:890` |
| `Attestation` | interface (`Verify`/`VerifyChain`/`VerifySignature`) | `types.go:101` |
| `VerifyOptions` | type | `types.go:150` |
| `(*VerifyOptions).Validate() error` | method | `types.go:318` |
| `DefaultVerifyOptions() *VerifyOptions` | func | `types.go:335` |
| `InsecureVerifyOptions() *VerifyOptions` | func | `types.go:344` |
| `Result` | type | `types.go:214` |
| `(*Result).String() string` | method | `types.go:266` |
| `Evidence` | type | `invariants.go:73` |
| `VerifyInvariants(ev *Evidence) error` | func | `invariants.go:215` |
| `KnownFormat(format string) bool` | func | `invariants.go:200` |
| `Normalize(format string) string` | func | `invariants.go:195` |
| `FormatAndroidKey`, `FormatYubiKeyPIV`, `FormatTPM2`, `FormatDICE` | consts | `invariants.go:60-65` |

Plus configuration and wiring that connect the package to CSR issuance,
covered by this folder because no other converted folder documents them by
name:

| Symbol | Kind | Where |
|---|---|---|
| `AttestationConfig` | type (`pkg/config`) | `attestation.go:54` |
| `(*AttestationConfig).Verifiers(roots truststore.PurposeLister) (map[string]*attestation.Verifier, error)` | method | `attestation.go:94` |
| `(*AttestationConfig).PeerGateMode() (peergate.Mode, error)` | method | `attestation.go:75` |
| `(*XKMSService).SetAttestationVerifiers(map[string]*attestation.Verifier) error` | method (`pkg/xkms`) | `servicer_ca.go:440` |
| `(*XKMSService).AttestationFormats() []string` | method | `servicer_ca.go:465` |
| `(*XKMSService).AllowUnboundAttestationFormats(allow bool)` | method | `servicer_ca_attestpolicy.go:56` |

## Invariants

- **`VerifyChainAnchored` fails closed with zero anchors.** It returns
  `ErrNoTrustAnchors` rather than degrading to `VerifyChain`'s structural-only
  path (`verifier.go:354-367`). `SetAttestationVerifiers` and
  `AttestationConfig.Verifiers` both additionally refuse to construct or
  register an anchorless verifier in the first place
  (`servicer_ca.go:451-453`, `attestation.go:139-141`) — the same guarantee
  enforced twice, at config load and at wiring. The exception is a format
  anchored on the trust store (`tpm2`, `android-key-attestation`): it may start
  empty, and `VerifyChainAnchored` refuses every chain until a root is imported.
- **Chain anchoring alone is not provenance.** `VerifyChain` with no anchors
  configured validates structure only; it is `VerifyChainAnchored` a caller
  must use to gate a security decision on hardware provenance
  (`verifier.go:287-291`).
- **Binding and freshness invariants are not configurable**, except one
  narrow, logged opt-in. `VerifyInvariants` enforces `ErrKeyNotBound` and
  `ErrStaleEvidence` unconditionally; only `ErrBindingUnavailable` (the
  evidence *cannot express* the binding this format needs) can be waived, via
  `AllowUnboundAttestationFormats(true)` — off by default, and every waived
  issuance is logged at `WARN` with the exact consequence stated
  (`servicer_ca_attestpolicy.go:48-60,107-118`).
- **Anchors are per format.** A verifier is registered per attestation
  format string (case-insensitive, `normalizeAttestationFormat`); a Yubico
  anchor can never validate a TPM chain (`servicer_ca.go:525-527`).
- **Binding is per-format, and the mechanism is fixed, not policy.**
  `formatProfile.bindLeafSPKI` (Android, PIV, DICE) compares
  `RawSubjectPublicKeyInfo` directly; `bindTPMCertify` (TPM2) compares
  through `tpm2.VerifyCertifyRaw` because a TPM Name is a digest over the
  public *area*, not derivable from a public key
  (`invariants.go:127-183,271-292`).
- **Freshness is per-format.** A format with a `challenge` function (Android, DICE)
  must carry the issued one; TPM2 checks one in the `TPM2_Certify` extraData
  when the caller issued it; supplying `ExpectedChallenge` for a format with none is
  itself an error (`ErrStaleEvidence`), not silently ignored
  (`invariants.go:233-268`). PIV deliberately has no challenge mechanism —
  its attestation certificate is minted once and is static
  (`invariants.go:155-164`).
- **`VerifyInvariants` must run after anchoring, never before.** Its own doc
  comment says so: everything it reads is only meaningful once the evidence
  is known to descend from a configured root (`invariants.go:206-214`).
- **The CSR-attestation gate never calls `Verify`/`VerifySignature`.** See
  [`architecture.md`](architecture.md) §"Two checks belong to different call
  paths" — `verifyCSRAttestation` builds a statement with only `Format` and
  `CertificateChain` and calls `VerifyChainAnchored`, not `Verify`. Proof of
  possession for that path comes from the CSR's own self-signature plus (for
  TPM2) the `TPM2_Certify` signature checked inside binding — not from
  `AttestationStatement.Signature`.
- **`VerifyOptions.FreshnessWindow` defaults on validate, not on
  construction.** `(*VerifyOptions).Validate()` sets it to 300 only when
  `CheckFreshness` is true and the window is still zero
  (`types.go:318-332`); a caller that skips `Validate()` and reads the field
  directly sees zero.

## Errors

All are typed sentinels (`errors.New`), matched with `errors.Is`; none are
constructed with `fmt.Errorf`.

Chain/signature (`errors.go`): `ErrSignatureVerificationFailed`,
`ErrChainVerificationFailed`, `ErrNonceMismatch`, `ErrEmptyCertificateChain`,
`ErrCertificateExpired`, `ErrCertificateNotYetValid`, `ErrEmptySignature`,
`ErrNilAttestingKey`, `ErrNilAttestedKey`, `ErrUnsupportedKeyType`,
`ErrUnsupportedSignatureAlgorithm`, `ErrInvalidSelfSignedCert`,
`ErrInvalidChainSignature`, `ErrMissingTimestamp`, `ErrInvalidTimestamp`,
`ErrFutureTimestamp`, `ErrAttestationExpired`, `ErrMissingPCRs`,
`ErrPCRMissing`, `ErrPCRMismatch`, `ErrNilVerifyOptions`,
`ErrNegativeFreshnessWindow`, `ErrMarshalAttestedKey`, `ErrNilStatement`,
`ErrNoTrustAnchors`, `ErrChainNotAnchored`.

Invariants (`invariants.go:35-57`): `ErrKeyNotBound` (the CSR key is not the
attested key — "the most important check in the whole path"),
`ErrStaleEvidence` (challenge mismatch, or a challenge supplied for a format
with none), `ErrUnknownFormat` (no profile for the format), `ErrBindingUnavailable`
(the format's binding mechanism is understood but the evidence to check it is
missing — the one waivable case).

Configuration (`pkg/config/attestation.go:30-45`): `ErrAttestationFormatEmpty`,
`ErrAttestationTrustStoreMissing`, `ErrAttestationTrustStoreEmpty`. Two keys
that name one format are refused with an unexported error.

CSR-gate wrapping (`pkg/xkms`): `servicer_ca.go:40-65` declares
`ErrAttestationRequired`, `ErrAttestationVerificationFailed`,
`ErrAttestationNotConfigured`, `ErrAttestationFormatNotConfigured`,
`ErrAttestationVerifierInvalid`; `servicer_ca_attestpolicy.go:28-45`
translates the invariant errors above into `ca:`-prefixed sentinels
`ErrAttestationKeyNotBound`, `ErrAttestationStale`,
`ErrAttestationUnbindableFormat`, each wrapping the `pkg/attestation` cause
via `ErrOperationWrap` so `errors.Is` reaches both.

CSR-gate wrapping (`pkg/ca`, TCG-CSR-IDEVID path only):
`ErrTCGCSRVerificationFailed` (`pkg/ca/errors.go:410`) wraps both the
envelope-signature failure and a `VerifyInvariants` failure — the two are
distinguished by the wrapped `errs.Detail`'s text, not by a second sentinel
(`pkg/ca/tcg.go:571-574,585-590`).

## Configuration

Top-level `attestation:` key on the xkmsd `Config` (`pkg/config/config.go:71`,
`yaml:"attestation,omitempty"`). `nil` means attestation-gated CSR signing
fails closed for every format (`config.go:68-70`).

```yaml
attestation:
  formats:
    tpm2:
      external_root_paths:
        - /etc/xkms/tpm-manufacturer-root.pem
    yubikey-piv:
      external_root_paths:
        - /etc/xkms/yubico-piv-root.pem
    android-key-attestation:
      embedded_roots:
        - google-hardware-attestation   # pkg/attestation/truststore.GoogleHardwareAttestation
```

`Formats` keys are attestation format identifiers as they appear on the wire
(`transport.SignCSRRequest.AttestationFormat`), matched case-insensitively and
without surrounding spaces; two keys that name one format are refused. The
formats are `tpm2`, `yubikey-piv`, `android-key-attestation` and `dice`.
Each value is a `truststore.Config` (`pkg/attestation/truststore/config.go:60`):
`embedded_roots` (currently only `google-hardware-attestation` is a known
value) and/or `external_root_paths` (PEM files on disk).

- `yubikey-piv` and `dice` anchor on the roots named here. Zero roots is
  `ErrAttestationTrustStoreEmpty`, not an anchorless verifier.
- `tpm2` and `android-key-attestation` anchor on the server's trust store when
  it has one. The roots named here are imported into it, and a root removed or
  quarantined there stops anchoring. The block is required but may be empty; the
  format then refuses attestations until a root is imported, and the server
  logs a warning at startup.

Two more keys stand beside `formats`: `peer_gate` (`off`, `optional`,
`required`; see [`../attested-peer/user.md`](../attested-peer/user.md)) and
`results` (see [`architecture.md`](architecture.md#signed-per-layer-attestation-results)).

There is no config surface for `AllowUnboundAttestationFormats` — it is an
embedder-only Go API call, off by default, with no YAML key or CLI flag. That
is deliberate: the knob widens a security gate, and the codebase's config
surface never exposes one that does that silently.

## Test strategy

- **Unit** — `pkg/attestation/verifier_test.go` (signature/chain paths),
  `verifier_anchor_test.go` (`VerifyChainAnchored` fail-closed and
  anchored-accept cases), `verifier_extended_test.go` (extended coverage of
  every verification branch), `invariants_test.go` (binding and freshness
  per format), `types_test.go` (`Validate`, `DefaultVerifyOptions`,
  `InsecureVerifyOptions`).
- **Configuration** — `pkg/config/attestation_test.go`
  (`AttestationConfig.Verifiers`, including the anchorless-format rejection).
- **CSR-gate integration** — `pkg/xkms/servicer_ca_test.go` and
  `servicer_ca_androidkey_test.go` exercise `verifyCSRAttestation` and
  `enforceAttestationInvariants` end to end, including the
  `AllowUnboundAttestationFormats` waiver path and its `WARN` log.
- **Server wiring** — `pkg/server/server_test.go` covers
  `Config.Attestation` → `SetAttestationVerifiers` startup wiring, including
  the fail-closed error path when `Verifiers()` returns an error.
- **TCG-CSR-IDEVID path** — no `pkg/ca` test references
  `attestation.VerifyInvariants`/`Evidence` by name; the call at
  `tcg.go:579` is exercised indirectly through `pkg/ca`'s own
  `SignTCGCSRIDevID`/`tcg_conformance_test.go` suite, not by a test owned by this
  feature. A binding failure specific to that path (a forged
  `TPM2_Certify` structure, for instance) is not separately regression-tested
  here — verify against `pkg/ca`'s suite, not this folder's, before relying
  on that case.
- Run a single package: `go test ./pkg/attestation/...`.

## Attestation Verifier transports

The eight Verifier verbs are `transport.AttestationAppraisalService`
(`pkg/api/transport/types_attestation_appraisal.go:27`). Every client
transport implements them; USB returns `ErrNotSupported`. The servers are
REST (`pkg/api/rest/handlers_attestation_appraisal.go`), gRPC
(`pkg/api/grpc/service_attestation_appraisal.go`) and MCP
(`pkg/api/mcp/handlers_attestation_appraisal.go`). Each delegates to
`XKMSService`, which takes the tenant from the caller's identity, and maps
errors through `apierrors.AttestationAppraisalClassOf`
(`pkg/api/apierrors/tables.go:425`).

Invariants:

- A tenant's records are invisible to another tenant, and a quote appraised
  by another tenant does not verify against them.
- A server with no Appraiser answers every verb unavailable (REST 503, MCP
  `ErrCodeServiceUnavailable`).
- Each verb has one permission, the same on every transport. The REST and MCP
  golden tables and `pkg/api/authz_consistency_test` pin it. All
  eight are self-scoped (`pkg/apimodule/module_scopes.go`).

Tests:

- `pkg/api/{rest,mcp}/handlers_attestation_appraisal_test.go` and
  `pkg/api/grpc/service_attestation_appraisal_test.go`: a genuine quote
  verifies against stored endorsements and reference values, tenant
  isolation, error mapping, and the no-Appraiser answer. The REST test also
  drives the wire client.
- Each transport's `transport_attestation_appraisal_test.go`: the client
  round trip and error mapping.
- `pkg/testutil/appraisaltest`: one call per verb, shared by the transport
  tests.
- `sdk/ts/src/attestationAppraisal.test.ts`: the TypeScript wire contract.

## Repository signing keys

`pkg/attestation/appraisal` (`signing_keys.go`, #1697):

| Symbol | Kind | Where |
|---|---|---|
| `ReleaseSigningKeyID` | const `"release-signing"` | `signing_keys.go:31` |
| `SigningKeyBinding`, `SigningKeyResolution` | types | `signing_keys.go:44`, `:111` |
| `ValidateRepository` | func | `signing_keys.go:123` |
| `Appraiser.SetSigningKeyBinding` / `GetSigningKeyBinding` / `ListSigningKeyBindings` / `DeleteSigningKeyBinding` / `ResolveSigningKey` | methods | `signing_keys.go:147`–`:200` |
| `SigningKeySource`, `WithSigningKeySource` | interface, option | `signing_keys.go:217`, `:224` |
| `Appraiser.RepositorySigningKey`, `Appraiser.TenantSigningKeys` | methods | `signing_keys.go:230`, `:248` |
| `XKMSService.SigningPublicKey` | method (a `SigningKeySource`) | `pkg/xkms/servicer_signing_keys.go:136` |
| `image.SigningKeyResolver`, `VerifierConfig.SigningKeys` | interface, field | `pkg/image/verifier.go:99`, `:83` |

`sdk/go` re-exports these under an `Attestation` prefix
(`sdk/go/attestation_appraisal.go:56`, `:162`–`:185`, `:313`–`:338`), plus
`ImageSigningKeyResolver`, `NewRepositoryImageSigner` and
`ErrImageSigningKeyMismatch` (`sdk/go/image.go:136`, `:163`, `:234`).

Invariants:

- An unbound repository resolves to `ReleaseSigningKeyID` with
  `Default: true`; resolution never returns not-found.
- A repository's CoRIM verifies under the repository's key alone. The
  tenant's `reference-signer` endorsements do not apply to it
  (`verifyReferenceValues`, `signing_keys.go:285`).
- The Appraiser sees public keys only, through its `SigningKeySource`.
  Verifying a repository's signature without one is a `*ConfigError`
  (`signing_keys.go:230`).
- Every `XKMSService` signing-key verb authorizes
  `attestation_signing_keys:{bind,get,list,sign}` itself
  (`authorizeSigningKeys`, `pkg/xkms/servicer_signing_keys.go:64`), as well
  as being gated on the wire. The resource is `pkg/auth/permissions.go:160`, and
  the module scopes are at `pkg/apimodule/module_scopes.go:172`–`:185`.

Errors (`pkg/attestation/appraisal/errors.go:79`–`:184`):

- `ErrInvalidRepository` / `*RepositoryError`;
- `ErrInvalidSigningKey` / `*SigningKeyError`, for a bad key ID or backend
  name;
- `ErrSigningKeyRefused` / `*SignerRefusedError`, for a CoRIM signed by
  another key;
- in `pkg/xkms`, `ErrSigningKeyForbidden` / `*SigningKeyPermissionError`
  (`servicer_signing_keys.go:40`, `:45`);
- in `pkg/image`, `ErrSigningKeyMismatch` (`errors.go:205`).

One table, `apierrors.SigningKeySentinelClasses`
(`pkg/api/apierrors/tables.go:350`), classifies these errors for gRPC, MCP
and REST.

Tests:

- `pkg/attestation/appraisal/signing_keys_test.go` and
  `signing_keys_verify_test.go`: binding lifecycle, validation, resolution,
  and CoRIM refusal under another key;
- `pkg/image/verifier_signing_key_test.go`: image key mismatch;
- `pkg/xkms/servicer_signing_keys_test.go`: permission refusals and
  `ErrNotConfigured`;
- `pkg/api/{rest,mcp}/handlers_signing_key_test.go` and each transport's
  `transport_signing_key_test.go`: the wire round trip and error mapping;
- `sdk/ts/src/signingKey.test.ts`: the TypeScript wire contract.

## Host and container evidence

`HostEvidence.AKIntermediates` and `ContainerEvidence.AKIntermediates`
(`pkg/attestation/appraisal/host.go:41`, `container.go:50`) carry the CA
certificates between the AK certificate and the endorsed `ak-root`, issuer
first, without the leaf. `akChainPEM` (`host.go:274`) forwards the leaf, then
each intermediate, into `AppraiseQuoteRequest.AKCertificatePEM`, so an AK
issued by an intermediate chains to a root-only endorsement. A nil entry is
`ErrInvalidAKIntermediate` / `*AKIntermediateError` (`errors.go:91`, `:140`),
re-exported by `sdk/go` as `ErrAttestationInvalidAKIntermediate` /
`AttestationAKIntermediateError`. Test:
`TestAppraiser_AppraiseContainerAKIntermediates`; host and container evidence
share `akChainPEM`, so it covers both.

## Consumers

- `pkg/config.AttestationConfig.Verifiers(roots)` — config → `map[string]*Verifier`.
- `pkg/xkms.XKMSService.SetAttestationVerifiers`/`verifyCSRAttestation`/
  `enforceAttestationInvariants` — the CSR-issuance gate for the generic
  `SignCSR` route; see [`../certificate-authority/`](../certificate-authority/)
  for the CA side of `SignCSR` and its route.
- `pkg/ca` (`tcg.go:579-590`) — the TCG-CSR-IDEVID enrollment path
  (`SignTCGCSRIDevID`) calls `attestation.VerifyInvariants` directly, for
  `FormatTPM2` only, with no `ExpectedChallenge` (that ceremony's freshness
  comes from credential activation and the quote, not a CA-issued
  challenge). It does **not** go through `AttestationConfig`/
  `SetAttestationVerifiers` — EK trust for this path is anchored separately,
  through `MultiIdentityCAConfig.TCGConfig.TrustAnchors`
  ([`../certificate-authority/engineering.md`](../certificate-authority/engineering.md)).
  Failures surface as `ca.ErrTCGCSRVerificationFailed`
  (`pkg/ca/errors.go:410`), wrapping the same `pkg/attestation` invariant
  errors this folder documents, not the `pkg/xkms` wrapper sentinels above.
- `pkg/server.Server` — startup wiring for the `pkg/xkms` path only, fatal on
  a broken anchor configuration (`server.go:1326-1354`).
- `examples/attestation/basic-attestation` — a narrated walk through
  `DefaultVerifyOptions`/`InsecureVerifyOptions` and the full `Verify` call
  shape; not itself a production consumer (see
  [`architecture.md`](architecture.md)).

## release-signing-key

The detail behind the `release-signing-key` row of [SPEC.md](../SPEC.md). The
binding verbs, the default key and the invariants stand under [Repository
signing keys](#repository-signing-keys).

- The tenant scope is `TenantScopedBackend.Signer`
  (`pkg/xkms/backend_tenant.go`). The per-board OTA key is named by
  `OTAImageKeyID` (`pkg/xkms/ota_image_keys.go`).
- `SignReleaseCoRIM` (`pkg/xkms/release_signing.go`) signs a CoRIM with the
  resolved key through `refvalue.Sign`, whose output `refvalue.VerifySigned`
  accepts.
- `RepositorySigner` (`pkg/xkms/release_signing.go`) gives
  `image.NewRepositorySigner` the image signer, re-exported for go-quicbaas as
  `NewRepositoryImageSigner`.
- The CLI verbs are `xkmsctl key signing-key sign`, `set`, `get`, `list`,
  `delete` and `resolve`.

Tests: `TestSignReleaseCoRIM_DefaultsToReleaseKey`,
`TestRepositorySigner_DefaultsToReleaseKey`,
`TestRepositorySigner_BindingOverridesReleaseKey`,
`TestSigningKeys_TenantIsolation`, `TestSigningKeys_SignNeedsPermission`,
`TestRepositoryImageSigner_SDKOnly` and `TestSigningKeyCLI_EveryTransport`.

Seams: provides go-quicbaas (per-repository signing-key naming through
`sdk/go`); default signer for `image-signing`.

## verifier-appraisal-seam

The detail behind the `verifier-appraisal-seam` row of [SPEC.md](../SPEC.md).
The history the move carried stands in [architecture.md](architecture.md).

- `NewAppraiser` builds the `Appraiser`; its methods include
  `PutReferenceValues`, `AppraiseQuote`, `AppraiseHost` and
  `AppraiseContainer`. `NewStore` builds the tenant-scoped endorsement and
  reference-values store.
- `XKMSService` takes the Appraiser through `SetAttestationAppraiser`
  (`pkg/xkms/servicer_attestation.go`). `sdk/go` re-exports the constructors
  as `NewAttestationAppraiser` and `NewAttestationAppraisalStore`.

Open: the go-quicbaas re-export is not yet released. go-quicbaas v0.16.1-alpha
requires go-xkms v0.49.0-alpha, which holds no `pkg/attestation/appraisal`.

Seams: receives from go-quicbaas, which re-exports the moved code.

## attestation-manifest (planned)

The requirement in full behind the `attestation-manifest` row of [SPEC.md](../SPEC.md). It is planned, not built.

- A service's manifest is a head and one document per layer (hardware,
  firmware, boot, os, node, vm, unit, application, properties, declarations)
  in one published EAT profile with a submodule per layer.
- The head, signed by the Verifier in the algorithm the cryptographic agility
  contract selects
  ([crypto-agility/engineering.md](../crypto-agility/engineering.md)), binds
  the service identity, the serving-key digests, a serial, the previous head's
  digest, every layer document's digest, and a validity no longer than the
  attestation result's.
- Every registered mandatory field is present with a value or an explicit
  `not-measured`, `not-available` or `withheld`.
- Each head is a transparency-log entry, and a head without a receipt, or one
  that does not extend the previous serial, is refused.
- The manifest format is an open specification: the profile, the claim list,
  the filter language and the test samples are in
  [`pkg/attestation/manifestspec/`](../../pkg/attestation/manifestspec/README.md)
  under the Apache License 2.0.
- Builds on `attestation-results`.

Seams: go-quicbaas `unit-manifest-claims` and `application-manifest-claims`
supply the unit and application layers; provides go-trusted-platform
`manifest-service`, whose host manifest this schema replaces, and go-quicbaas
`manifest-sdk`.

## manifest-policy (planned)

The requirement in full behind the `manifest-policy` row of [SPEC.md](../SPEC.md). It is planned, not built.

- One evaluator answers a declarative filter over a manifest: predicates on
  registered claim paths, `all`, `any` and `none` over lists, and a weakest
  accepted class per predicate that defaults to `verified`, so a predicate
  matches an endorsed or declared claim only when it says so and names the
  endorser.
- The same document is a release condition, a placement constraint and a call
  policy.
- The grammar has no functions, regular expressions or joins, so every
  predicate maps to an index lookup.
- The two reference queries (only local hardware key storage; or also keys of
  a named cloud validated to FIPS 140-3) are golden tests.
- Builds on `attestation-manifest`.

Seams: serves `attested-key-release`; provides go-quicbaas
`manifest-placement` and `manifest-call-policy`, re-exported by go-quicbaas
`manifest-sdk`.

## attestation-results

The detail behind the `attestation-results` row of [SPEC.md](../SPEC.md).

attested-key-release and the later attestation slices build on these results. verifier-consolidation, claim-registry and crypto-agility come first, all in this repository.

## attestation-verifier

The detail behind the `attestation-verifier` row of [SPEC.md](../SPEC.md).

- `VerifyAndroidDeviceKey` verifies a hardware-held Android device key: it must anchor in the trusted roots, be generated in at least a TEE with SIGN purpose, sit on a locked device with verified boot, and be held by an allow-listed application.
- Reference-value replay applies TCG extend arithmetic in any bank (sha256, sha384): it replays an event log up to a replaced component event and extends the component digest from a signed CoRIM.
- The appraisal library and its tenant-scoped DAO store are `pkg/attestation/appraisal` (`verifier.go:729`, `store.go:87`), served by the `XKMSService` verbs in `pkg/xkms/servicer_attestation.go` under the `attestation_endorsements`, `attestation_reference_values` and `attestation_verifier` permissions, and re-exported by `sdk/go/attestation_appraisal.go`; the 8 verbs are served over REST (the `/attestation/endorsements`, `/attestation/reference-values` and `/attestation/appraise` routes in `pkg/api/rest/routes.go`), the embedded transport, MCP (the `attestation.endorsement.*`, `attestation.reference_values.*` and `attestation.appraise` tools in `pkg/api/mcp/server.go`), QUIC, gRPC (`AppraiseAttestationQuote` and the store methods in `pkg/api/grpc/service_attestation_appraisal.go`) and the Unix socket, and the USB transport returns `ErrNotSupported` (`pkg/api/transport/usb/transport_attestation_appraisal.go`).
- `transport.Client` embeds `AttestationAppraisalService` (`pkg/api/transport/client.go`, aliased in `sdk/go/transport/client.go`), and xkmsctl carries the endorsement, reference-values and appraise verbs (`cmd/xkmsctl/attestation_endorsement.go`, `attestation_reference_values.go`, `attestationAppraiseCmd` in `attestation_appraise.go`); `NewAttestationVerifier` stays in-process (`sdk/go/attestation_verifier.go:60`), which xkey calls today (`go-xkey/cmd/xkey/cmd/device_attest.go:261`, `tpm_ek.go:402`).

## provider-placement-claims

What the Appraiser does with a cloud provider's identity document (SPEC row `provider-placement-claims`, [plan 3497](../plans/3497.md)). The design is in [architecture.md](architecture.md#placement-from-a-provider-document).

| Symbol (`pkg/attestation/appraisal`) | Role |
|---|---|
| `AppraiseQuoteRequest.ProviderDocument` | The document: provider, bytes, detached signature. With it the attester quotes over `placement.Binding(hash, nonce, document)`, where `hash` is the quoted bank's (`SHA-256`, `SHA-384` or `SHA-512`) |
| `AttestationResult.Placement` (`Placement`) | Outcome, detail and the claims `infrastructure_provider`, `region`, `zone` and `instance_family`; nil when no document was sent |
| `WithPlacementKeys(*placement.Keys)` | The cached provider keys. `Keys.Put` replaces a provider's set; the Appraiser never fetches one |

| Outcome | When |
|---|---|
| `pass` | The document verified; the claims it states passed the registry as `endorsed` |
| `forged` | `placement.ErrForged`, `ErrNonceMismatch`, `ErrExpired` or `ErrMalformed` |
| `absent` | No verified quote, `placement.ErrKeysUnavailable`, `ErrUnknownProvider`, or a claim the registry refuses |

`AppraiseQuote` returns no error for a refused document. The detail carries the error's text, cut at 256 bytes. An empty document, or one over 64 KiB, has no binding, so the `quote` check is `absent`; it never falls back to the plain nonce.

Tests: `pkg/attestation/appraisal/placement_test.go`.

## boot-evidence

The detail behind the `boot-evidence` row of [SPEC.md](../SPEC.md).

The firmware layer holds the secure monitor, the secure OS and a firmware TPM's trusted application; the boot layer holds the boot loader, the kernel, its command line and initrd.

From a TCG crypto-agile event log replayed to quoted PCR values, the claims also include the first measurement, the firmware and option-ROM digests, the Secure Boot state with the PK, KEK, db and dbx contents and the authorities used (PCR 7), the unified kernel image and its sections (PCR 4 and 11) with the signer of its signed PCR policy, and the kernel, command line and initrd (PCR 9 and 12).

## ima-evidence (planned)

The detail behind the `ima-evidence` row of [SPEC.md](../SPEC.md).

- The parser takes the templates `ima-ng`, `ima-sig`, `ima-modsig` and `ima-buf`, and replays the list in the bank the quote names.
- The result is a claim set of the os layer in the claim registry. The claims include the IMA policy digest, the list's count and aggregate, violations, and the loaded kernel modules with their digests and signers.
- Acceptance: a recorded list and quote replay and yield os claims.

Built so far (`pkg/attestation/evidence/ima.go`, `pkg/attestation/appraisal/ima.go`): the parser reads the four templates and reports any other as unsupported; an `ima-modsig` file is compared by its own digest, and a measured buffer by its recorded name. Which of the two an entry measures is read from its quoted data, not from its template name, by `imaEntryKind`, private to `pkg/attestation/appraisal`. The third field of `ima-sig` and `ima-buf` data fits a file when it is empty or a signature (at most 64 KiB, first byte 3, 5 or 6), and a buffer when it is not empty and its digest is the entry's own. An entry that fits both is undecided: it is not looked up, never affirms, and is in `unknown` whatever reference values there are. In a list the quote proves, the `ima-log` check is `forged` for an entry that fits neither, and for a template name the data contradict: `ima-sig` on a measured buffer, `ima-buf` on a file's signature. A file with an empty third field contradicts neither name, since a measurement rule may name its template. In an unanchored list the check stays `absent` and names such entries. Still to build: the policy-digest claim, the aggregate and the kernel-module claims.
