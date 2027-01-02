# Attestation Verifier — Architecture

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-12-27

## The problem

Several unrelated hardware roots can back a key xkms is asked to certify —
YubiKey PIV, TPM 2.0, Android StrongBox, and whatever a future backend adds —
and each proves it a different way: a static PIV slot certificate, a
TPM2_Certify structure over a public area, an Android key-attestation X.509
extension. A CA that wants to gate certificate issuance on "this key lives in
hardware" needs one place that decides whether a chain of evidence is good
enough, or it needs that decision reimplemented once per format — three ways
to get it wrong instead of one, and a fourth vendor blocked until a fourth
copy exists.

Chain validity is not the whole answer, either. A structurally valid,
correctly-anchored attestation chain proves that *some* hardware produced
*some* certificate. It does not by itself prove that the hardware attested to
the *specific key* a CSR asks the CA to certify, or that the evidence is
fresh rather than a recording of an earlier exchange. Skipping that check
turns a public, replayable attestation chain — these travel with every
enrollment — into a certificate that reads as hardware-backed for a key that
was never near the hardware.

## Shape chosen: two checks that both have to pass

**Chain and signature verification** — `Verifier` (`verifier.go`) validates a
certificate chain structurally (each certificate signed by the next, none
expired) and, when trust anchors are configured, against those anchors.
`VerifyChainAnchored` is the fail-closed form: called with zero anchors it
returns `ErrNoTrustAnchors` rather than falling back to structural-only
validation, because a self-consistent chain the caller minted must never
satisfy an attestation gate (`verifier.go:354`). `Verify` additionally checks
a cryptographic signature over attestation data and, optionally, freshness
(timestamp/nonce) and TPM PCR values — the full flow for a self-contained
`AttestationStatement` produced by `AttestKey`.

**Format-specific invariants** — `VerifyInvariants`/`Evidence`
(`invariants.go`) answer the question chain validation cannot: does *this*
evidence bind to *this* CSR's key, and is it fresh. Binding is per-format,
because the mechanism is a property of the format, not a policy choice —
`FormatAndroidKey`/`FormatYubiKeyPIV`/`FormatDICE` bind by comparing the leaf's
`SubjectPublicKeyInfo` to the CSR; `FormatTPM2` binds through a
`TPM2_Certify` Name comparison (`tpm2.VerifyCertifyRaw`), because a TPM Name
is a digest over the public *area* and cannot be derived from a public key.
Freshness is likewise per-format: only formats that carry a challenge
mechanism (Android's attestation extension, the `eat_nonce` claim of a DICE
alias certificate) must carry one; PIV
attestation is deliberately never demanded a nonce, because a PIV slot
attestation certificate is minted once at key generation and is static
thereafter (`invariants.go:155-164`) — replay there is defeated by binding,
not freshness. For TPM2 a challenge is optional: when the caller issued one, it
must be the extraData of the `TPM2_Certify` structure. The TCG-CSR-IDEVID
carrier supplies none, because that certification is produced when the IDevID is
created, long before a CA picks one — freshness for *that* ceremony comes
from credential activation and the quote, both bound to values chosen
in-session (`pkg/ca/tcg.go:584-587`).

**One gate, several carriers.** `VerifyInvariants` is called from more than one
place because the evidence formats it checks are externally defined standards
delivered two different ways, not because the check itself differs:
`pkg/xkms.enforceAttestationInvariants` (`servicer_ca_attestpolicy.go:76`)
adapts a generic `SignCSR` request (PKCS#10 CSR plus a format-tagged
certificate chain) into `Evidence`; `pkg/ca`'s TCG-CSR-IDEVID path
(`tcg.go:579-590`) adapts the TCG-CSR-IDEVID packed structure (TPM public
areas and a `TPM2_Certify` structure, no PKCS#10 at all) into the same
`Evidence` shape, for `FormatTPM2` only. The ACME `device-attest-01` challenge
(`pkg/acme/challenges/device-attest-01/formats.go:153`, `tpm.go:97`) is the
third carrier. The code comment at the `pkg/ca` call
site says this outright: before this gate existed, "each route reached its
own conclusion by its own route, and they had already drifted apart"
(`tcg.go:567-573`).

**These are invariants, not policy.** The comment on them is explicit: "there
is no configuration that disables them" (`invariants.go:30-34`). The one
deliberate, logged escape hatch is narrower than that: a server can call
`XKMSService.AllowUnboundAttestationFormats(true)` to accept a format whose
binding mechanism the evidence *cannot express* (`ErrBindingUnavailable`) —
off by default, and every such issuance is logged at `WARN` with the
consequence spelled out (`servicer_ca_attestpolicy.go:48-60`). It does not
relax `ErrKeyNotBound` or `ErrStaleEvidence` — those two are not
configurable at all.

## Two checks belong to different call paths

This matters for reading the code correctly: `Verify()` (and the
`VerifySignature` it calls) verifies a self-contained `AttestationStatement`
— the shape `AttestKey` produces, with a `Signature` over `AttestationData`
proving the hardware itself signed the statement. The CSR-attestation gate
(below) does **not** build one of those. `verifyCSRAttestation`
(`pkg/xkms/servicer_ca.go:528`) constructs a statement carrying only `Format`
and `CertificateChain`, and calls `VerifyChainAnchored` — never `Verify` or
`VerifySignature`. Proof of possession there comes from elsewhere: the CSR's
own self-signature (`csr.CheckSignature()`,
`servicer_ca_attestpolicy.go:88`) plus, for TPM2, the `TPM2_Certify`
signature checked inside `VerifyInvariants`' binding step. In the current
tree, `Verifier.Verify`/`VerifySignature` are exercised by the package's own
tests and by `examples/attestation/basic-attestation` — no server-side
consumer calls them; the one production consumer uses the chain-anchoring and
invariant halves only. This is not a gap: an `AttestationStatement`'s
`Signature` field is a separate proof shape (a detached signature over
`AttestationData`) that the X.509-chain-only evidence formats
(`yubikey-piv`, `tpm2`, `android-key-attestation`) never populate, so nothing
today calls `Verify()` with a chain-based `Evidence`.

## Purpose-pooled checks: the same verifier, backed by a trust store

xkey verifies a phone's Android hardware chain, a TPM EK certificate and an
IDevID against the trust store's anchors for a certificate purpose. Until
go-xkms#1548 that was a second `Verifier` in `go-xkey/pkg/attestation`. It now
lives in `pkg/attestation/purpose.go` as methods on the one `Verifier`:

- `WithTrustStore(store, embeddedLoader)` (`purpose.go:84`) is a
  `NewVerifier` option (`verifier.go:81`). It backs the purpose-pooled checks
  with a `truststore.TrustStore` plus an optional loader of compiled-in roots.
- `WithRevocation(source)` (`purpose.go:96`) sets the Android attestation
  certificate revocation status list. `VerifyAndroidAttestation`
  refuses a verifier without one (`ErrNoRevocationSource`, `purpose.go:175`)
  and checks every certificate of the presented and the verified chain, the
  pool anchor included (`purpose.go:213`); a listed certificate fails with
  `ErrChainVerificationFailed` wrapping `android.ErrCertificateRevoked`.
- `BuildTrustPool(purpose)` (`purpose.go:356`) merges the store's anchors for
  the purpose with the embedded roots.
  - It refuses a non-anchor purpose (`ErrUnsupportedPurpose`,
    `purpose.go:361`). Neither an unknown purpose nor the synced quarantine
    that a paired device's certificates land in ever yields anchors. A root
    synced in that way cannot vouch for a phone, even one claiming Google's
    name.
  - It refuses an empty pool (`ErrNoTrustAnchors`).
  - It refuses a verifier built without a store (`ErrNilTrustStore`).
- `VerifyTPMAttestation` (`purpose.go:114`), `VerifyAndroidAttestation`
  (`purpose.go:167`), `VerifyIDevID` (`purpose.go:265`) and
  `VerifyPurposeChain` (`purpose.go:301`) return a `VerificationResult` with a
  `TrustLevel`. Chain failures wrap `ErrChainVerificationFailed`.

xkey reaches these only through the SDK aliases in
`sdk/go/attestation_verifier.go`: `NewAttestationVerifier`,
`WithAttestationTrustStore`, `WithAttestationRevocation`
(`sdk/go/attestation_revocation.go`), `AttestationVerificationResult` and the
`AttestationTrustLevel*` constants. The callers are:

- `go-xkey/pkg/attestation/device.go:266` (`LoadTrust`, the pairing attestation
  pool);
- `go-xkey/cmd/xkey/cmd/device_attest.go:262`;
- `go-xkey/cmd/xkey/cmd/device_enroll_phone_ca.go:74`;
- `go-xkey/cmd/xkey/cmd/tpm_ek.go:402`.

## Android device keys: the hardware bar

`VerifyAndroidDeviceKey` (`android_device.go:80`) verifies a DER chain as a
hardware-held device key against an `AndroidDeviceTrust`, which holds the
roots, an `android.ApplicationMatcher` and the `Revocation` status list
source. It also moved out of xkey in go-xkms#1548. A trust without a
`Revocation` source is refused with `ErrNoRevocationSource`
(`android_device.go:86`). In order it calls:

- `ParseDERChain` (`android_device.go:124`);
- `android.VerifyKeyAttestation` with `android.DeviceVerifyOptions`
  (`android/device.go:110`): the chain anchors in the roots, the key is at
  least TEE-held, and boot is not reported unverified. No nonce is checked,
  because the leaf carries the key's genesis challenge (#129). With
  `Revocation` set it checks every certificate of the presented and the
  verified chain against the status list (`android/extension.go:853`,
  `CheckRevocation` at `android/revocation.go:303`;
  `docs/references/android-key-attestation.md` §Certificate revocation status
  list): `REVOKED` and `SUSPENDED` fail with `android.ErrCertificateRevoked`,
  and a list that cannot be read or fetched fresh (RFC 9111 §4.2) fails closed
  with `android.ErrStatusListUnavailable`;
- `VerifiedTrustAnchor` (`android_device.go:142`): the anchor is read off the
  verified path, so a certificate the peer appended can never be named as it;
- `android.RequireAttestedBootState` (`android/device.go:121`): a
  hardware-enforced `RootOfTrust` must be present, locked and VERIFIED;
- `android.RequireAttestedKeyOrigin` (`android/device.go:141`): the
  hardware-enforced claims must be `Origin` GENERATED and `Purpose` including
  SIGN (#132);
- `android.RequireAttestedApplication` (`android/device.go:231`): the
  `attestationApplicationId` must satisfy the matcher (#1305).

It returns an `AndroidDeviceKey` holding the chain, the description, the root
of trust and the anchor. It makes no freshness claim; the caller proves
liveness by having the key sign a live nonce. xkey's `VerifyDeviceAttestation`
reaches it through `xkms.VerifyAndroidDeviceKey` and adds only the pairing
protocol's checks: the protocol version, the genesis challenge, the key
fingerprint and the transcript signature. Those stay in xkey because
`pairingproto` imports the SDK.

## Component boundaries

| Piece | Where | Owner |
|---|---|---|
| Chain/signature verifier | `pkg/attestation/verifier.go`, `types.go`, `errors.go` | this feature |
| Purpose-pooled checks (TPM EK, Android hardware, IDevID) | `pkg/attestation/purpose.go` | this feature |
| SDK surface for xkey and downstream consumers | `sdk/go/attestation_verifier.go` | this feature |
| Format-agnostic key-binding gate | `pkg/attestation/invariants.go` | this feature |
| Per-format trust-anchor config | `pkg/config/attestation.go` (`AttestationConfig`) | this feature |
| CSR-attestation gate (consumer, generic `SignCSR`) | `pkg/xkms/servicer_ca.go`, `servicer_ca_attestpolicy.go` | `pkg/xkms` |
| CSR-attestation gate (consumer, TCG-CSR-IDEVID device enrollment) | `pkg/ca/tcg.go:588-599` | `pkg/ca`, see [`certificate-authority`](../certificate-authority/) |
| Server startup wiring (consumer) | `pkg/server/server.go:1326-1354` | `pkg/server` |
| Attestation *generation* (`AttestKey`) | `pkg/backend/tpm2/attestation.go`, `pkg/backend/pkcs11/attestation.go`, `types.AttestingKeyProvider` | [`key-management`](../key-management/), [`tpm2`](../tpm2/), [`pkcs11-backend`](../pkcs11-backend/) |
| Attested-peer (quote → verdict, TLS binding) | `pkg/attestation/peer` | [`attested-peer`](../attested-peer/) |
| Android extension parsing | `pkg/attestation/android` | referenced here for `androidChallenge`; otherwise xkey's phone documentation |
| Well-known/external root pools | `pkg/attestation/truststore` | consumed by both this feature (`AttestationConfig.Verifiers`) and [`certificate-authority`](../certificate-authority/) (TCG EK trust) — not owned by either |

This folder documents the root `pkg/attestation` package: `verifier.go`,
`purpose.go`, `types.go`, `errors.go`, `invariants.go`, and the config/wiring that connects
them to CSR issuance. It does not document the `peer`, `android`, or
`truststore` subpackages — each has its own home, above — and it does not
document attestation *generation* (`AttestKey`), which is a key-provider
capability documented alongside the rest of key lifecycle management.

## Data flow

```
attestation:                              # xkmsd config, pkg/config.Config.Attestation
  formats:
    tpm2:
      external_root_paths: [/etc/xkms/tpm-manufacturer-root.pem]
    yubikey-piv:
      external_root_paths: [/etc/xkms/yubico-piv-root.pem]
    android-key-attestation:
      embedded_roots: [google-hardware-attestation]

  → AttestationConfig.Verifiers(roots)     (pkg/config/attestation.go:94)
      per format: truststore.New(cfg) → attestation.NewVerifier(...)
      tpm2 and android-key-attestation anchor on the server's trust store: the
      configured roots are imported into it, and it is read on every verification
      yubikey-piv and dice anchor on the configured roots only; zero roots is a
      config error, not an anchorless verifier

  → XKMSService.SetAttestationVerifiers(verifiers)   (pkg/server/server.go:1348, startup)
      a verifier with no anchors and no trust store behind it is rejected here
      too — defense in depth

CSR arrives with AttestationFormat/AttestationChain/AttestationNonce set
  (transport.SignCSRRequest, pkg/api/transport/types.go:1505-1509)

  → verifyCSRAttestation                    (pkg/xkms/servicer_ca.go:528)
      attestationVerifierFor(format) — fails closed if format unconfigured
      verifier.VerifyChainAnchored(stmt, opts)   — chain structure + anchoring;
                                                   for dice also dice.Verify: P-256 device
                                                   keys, nonce (required) and claims set
      → enforceAttestationInvariants           (servicer_ca_attestpolicy.go:76)
          builds Evidence{Format, Leaf, SubjectSPKI, ExpectedChallenge}
          attestation.VerifyInvariants(ev)       — binding to the CSR key + challenge
      → (android-key-attestation only) verifyAndroidCSRAttestation — deployment policy;
                                                   refused when no policy is set

  → issue, or refuse with a typed error
```

The TCG-CSR-IDEVID path (`CA.SignTCGCSRIDevID`, reached by
`POST /api/v1/ca/tcg/enroll/complete` and by ACME order finalization) calls the
same `VerifyInvariants` directly, without going through `pkg/xkms` or
`AttestationConfig` at all — it anchors EK trust separately, through
`MultiIdentityCAConfig.TCGConfig.TrustAnchors`
([`certificate-authority/engineering.md`](../certificate-authority/engineering.md)),
not through this feature's per-format `Verifier`s:

```
TCG-CSR-IDEVID arrives (packed TPM public areas + TPM2_Certify structure)
  → tpm2.VerifyTCG_CSR_IDevID_Stateless      — envelope signature (RSA-PSS/ECDSA)
  → attestation.VerifyInvariants(Evidence{Format: FormatTPM2, ...})  — binding only, no challenge
  → issue, or ca.ErrTCGCSRVerificationFailed
```

## Trust boundaries

- **Anchors are entirely operator-supplied**, per format. There is no
  auto-discovery, no vendor-root distribution, and no fallback to the system
  trust store — a format with no anchors is refused at the gate. A format
  anchored on its configured roots is refused earlier too:
  `AttestationConfig.Verifiers` refuses it at load time and
  `SetAttestationVerifiers` at wiring time. A format anchored on the trust
  store may start empty, and refuses every attestation until a root is
  imported.
- **A structurally valid chain is not, by itself, provenance.** `VerifyChain`
  says so explicitly in its own doc comment: with no anchors it validates
  structure only, "which proves nothing about hardware provenance because
  the whole chain is caller-supplied" (`verifier.go:287-291`).
  `VerifyChainAnchored` is the form that fails closed.
- **Binding is the check that matters most.** Anchoring establishes that
  *some* configured-vendor hardware exists; binding establishes that *this*
  hardware attested to *this* key. Skipping it is exactly the gap a public,
  replayable attestation chain would otherwise open.
- **Freshness is per-format, not universal.** A format with no challenge
  mechanism that is asked to carry one is refused (`ErrStaleEvidence`,
  `invariants.go:240-250`) — silently ignoring a caller-supplied challenge
  the format cannot check would let the caller believe freshness was
  verified when it was not.
- **The one policy knob is opt-in, narrow, and loud.**
  `AllowUnboundAttestationFormats` only widens `ErrBindingUnavailable`, never
  `ErrKeyNotBound` or `ErrStaleEvidence`, and every use is logged at `WARN`
  with the consequence stated in the log line.

## Rejected alternatives

- **Per-backend verification.** Rejected: TPM2 and PKCS#11 backends would
  each reimplement chain validation and binding, in slightly different ways,
  for the same CA-side decision. One verifier, format-pluggable invariants.
- **Stopping at chain anchoring.** Rejected: proves hardware provenance in
  general, not that the specific key was attested. `enforceAttestationInvariants`'s
  own comment calls key binding "the single most important check in the
  whole path" for exactly this reason (`servicer_ca_attestpolicy.go:31-35`).
- **A configurable invariant policy** (e.g., a flag to skip binding or
  freshness per deployment). Rejected — see "These are invariants, not
  policy," above. The one opt-in exists for a narrower case
  (`ErrBindingUnavailable`) and is logged every time.
- **A single verifier shared across every format.** Rejected: a Yubico
  anchor must never validate a TPM chain, or vice versa
  (`servicer_ca.go:525-527`). Verifiers are per-format, keyed and checked
  independently.

## Reference-value replay

`attestation.PredictPCRs` (`pkg/attestation/predict.go:48`) predicts the PCR
values a platform will measure after an update, from a signed CoRIM, for
[tpm-policies](../tpm-policies/architecture.md#branch-update-from-signed-reference-values)
branch updates. The CoRIM is verified first with `VerifySigned`
(`pkg/attestation/refvalue/refvalue.go:541`); the prediction trusts only a
manifest that verification returned.

The crypto policy governs signed reference values under its
`signed-document` use: `refvalue.Sign` signs only with an algorithm the
policies it is given allow, and `VerifySigned` checks the manifest's
algorithm against `VerifyOptions.OperatorPolicy` and `TenantPolicy` before it
verifies, accepting a retired one until its verify-until date. Without a
policy nothing is limited.

- **Final values.** A reference value without an environment class index is
  a final PCR value (`Manifest.PCRDigests`,
  `pkg/attestation/refvalue/refvalue.go:215`) and replaces the PCR as stated.
- **Components.** A reference value whose environment class carries an index
  is a `Component` (`refvalue.go:362`; `Manifest.ComponentDigests`,
  `refvalue.go:477`): its measurement key is the PCR and its index the event's
  ordinal within that PCR, counted from 0 without `EV_NO_ACTION` events.
  The node's boot event log is checked against the live PCRs with
  `VerifyEventLog` (`pkg/attestation/evidence/eventlog.go:441`), then replayed
  with `EventLog.ReplayWith` (`eventlog.go:356`), which extends each
  `Substitution`'s digest (`eventlog.go:340`) in place of the event it names:
  TCG extend arithmetic, `PCR = H(PCR ‖ digest)`, over the requested bank
  (sha256, sha384). A substitution naming no event in the log is a
  `*SubstitutionError` (`pkg/attestation/evidence/errors.go:135`).
  `EventLog.Replay` (`eventlog.go:333`) is `ReplayWith` without substitutions.
- **Uncovered PCRs.** A selected PCR the CoRIM does not mention keeps its live
  value.
- **Refusals.** A PCR given both a final value and a component is
  `ErrConflictingReference`, a PCR given more than one final value
  `ErrAmbiguousReference`, and a CoRIM covering none of the selected PCRs
  `ErrNoReferencedPCR` (`pkg/attestation/errors.go:117-125`).

## Appraisal: the RFC 9334 Verifier

`pkg/attestation/appraisal` is the Verifier role of RFC 9334 §3. It appraises
TPM evidence against a tenant's endorsements and signed reference values, and
returns an attestation result. It moved here from go-quicbaas (#1608) with
its history: the go-quicbaas lineage enters at merge `9a146f6d7`. The
Appraiser (`verifier.go`) is carried over from `3a7666548`, the container
appraisal (`container.go`) from `ff9f87846` and the host appraisal
(`host.go`) from `39847dfeb`; the tenant-scoped store (`store.go`) was
written here for the move (`e0953c105`).

- **Store.** `NewStore` (`pkg/attestation/appraisal/store.go:87`) keeps
  endorsements and reference values in the qrdb DAO database `attestation`,
  keyed by tenant. A tenant that names no record scope is `ErrInvalidTenant`.
- **Endorsements.** An endorsement is a `reference-signer` (a CA or pinned
  key a signed CoRIM must verify under) or a trust root of a registered
  attestation format, such as `ak-root` (a CA the AK certificate must chain
  to). The root kinds are the root purposes of the server's format registry
  (`pkg/attestation/format`), read on each store, so a format registered at
  start brings its own root kind; a root kind needs a CA certificate. They
  are managed with `PutEndorsement`, `ListEndorsements` and
  `DeleteEndorsement` (`pkg/attestation/appraisal/verifier.go:749`, `:869`,
  `:948`).
- **Reference values.** `PutReferenceValues` (`verifier.go:959`) stores a
  signed CoRIM only if a stored reference-signer verifies it; otherwise it
  returns `ErrReferenceValuesRejected`. `GetReferenceValues`,
  `ListReferenceValues` and `DeleteReferenceValues` (`verifier.go:1117`,
  `:1126`, `:1139`) read and remove them.
- **Quote appraisal.** `AppraiseQuote` (`verifier.go:1151`) runs four checks:
  the AK certificate, the quote, the event log and the baseline. Each check
  reports `pass`, `forged`, `absent` or `skipped`. The result is verified only
  if every check that ran passed and none was absent. A request that carries
  the kernel's IMA list (`ima_log`) adds a fifth check, `ima-log`: the list
  is replayed against the quoted register 10 and each proven file is compared
  with the signed file entries. The check passes only when the list's first
  entry, `boot_aggregate`, matches the quoted registers 0 to 9, so the list
  is tied to this boot. Only when that check judged the list is register 10
  left out of the fixed baseline comparison; whenever a list is supplied,
  judged or not, register 10 is left out of the firmware event log's
  replay, which never records the kernel's runtime extensions, unless the
  quote holds register 10 at its reset value; a baseline left with no
  register to compare is `absent`, never a pass. A signed folder that
  excuses unlisted files must be clean and is never `/`. A signed text key
  with no leading `/` names a measured buffer (such as `kexec-cmdline`) by
  its recorded name, which has `_` for each space: it is compared with
  measured buffers only, a path with file entries only, and no folder excuses
  a buffer. Reference values that name buffers and no file or folder keep
  register 10 in the fixed comparison; their buffers are still compared, and
  one that differs is forged. The quote does not cover an entry's template
  name, so whether it measures a file or a buffer is read from its data; an
  entry whose data fits both is `unknown` and never affirms. A proven list is
  forged when an entry's data fits neither, or shows that its template name
  was written over; an unanchored list stays `absent` and the check names the
  entry. A file with no signature recorded under `ima-buf` is judged as a
  file, because a measurement rule may name its template. Every transport
  carries the list except USB, which has no appraisal, and each but the
  embedded one limits the size of the request: see [`api.md`](api.md)
  §"The IMA list". A client
  refuses a verdict that did not judge the list it sent. Every result has its own
  identifier, a format version and the platform class the Verifier judged.
  It names the launch entries of the launch log, and those a policy exception
  (an allow-unsigned grant) admitted, only when the log replays to every
  launch register a verified quote vouches for: an altered log yields none.
  Its launch coverage says how much launch history the log proves:
  `since-boot`, `since-reset` when a launch register is one of PCRs 16 to
  23 (a process can reset 16 and 23 during a boot, a dynamic launch 17 to
  22), or `unproven`; it is unset without a launch log. A log that names a
  register or bank outside the verified replay, if only by an anchor, is
  `unproven`. A log whose anchor on a replayed register is not the
  register's reset value is `forged`, so it proves nothing.
  An Appraiser with a results store keeps every result under its identifier
  (`Results.Get`), besides the latest result of each attestation key.
- **Hosts and containers.** `AppraiseHost` (`pkg/attestation/appraisal/host.go:204`)
  refuses a host whose quoted PCRs diverge from the reference values, with a
  `*HostAppraisalError` that unwraps to `ErrHostNotVerified`, and also to
  `ErrPCRMismatch` when PCRs diverged. It also refuses PCR reads that do not
  reproduce the quoted digest (`ErrQuoteNotBound`). `AppraiseContainer`
  (`pkg/attestation/appraisal/container.go:74`) applies the same checks to a
  container launch's evidence. Neither accepts the attestation key of a
  virtual TPM: the `ak-certificate` check is then `absent`. go-xkms has no container runtime; the embedder
  that launches the container calls these with the tenant directly.
  Planned (`docs/plans/2625.md`): the host appraisal, the registers a set
  covers and whether a set admits a value on a register (`ReferenceAdmits`)
  are served verbs, for a node whose Verifier runs on another machine.
- **Launch log.** A host's launch (measurement) log is judged by its own
  chain first: a broken sequence or hash chain is `forged` even when no quote
  verified or the quoted PCR set is refused. A sound log with no verified
  quote is `absent`. A launch register the verified quote does not cover is
  `absent` as well, whatever bank the log names for it; only a covered
  register can contradict the log. The reason of a passing check names, by
  bank and index, the registers that were replayed and the logged registers
  no quote vouches for. A register in another bank is never reported as
  quoted, and a bank name no TPM holds is not repeated. Planned
  (`docs/plans/2625.md`): the check is one of any log over a register,
  `measurement-log`. An entry carries content go-xkms does not read
  (`content`) and names the signed set it is checked against, by owner and
  name (`set_owner`, `set_name`). A log that does not replay to its
  register fails the boot result. Each entry is reported in `log_entries` as
  proven or not (`proven`) and listed or not (`listed`), with its measured
  bytes; an entry its set does not list
  fails no layer of the node and counts in the result of layer `unit`, which
  the composing host supplies. A composing host adds its own check of the
  measured bytes to the format registry.
- **Service layer.** `XKMSService` holds the Appraiser in a subsystem
  (`SetAttestationAppraiser`, `pkg/xkms/servicer_attestation.go:33`). Its
  verbs (`:52`–`:158`) take the tenant from the caller's identity
  (`callerTenant`), so one tenant cannot read or appraise against another's
  records. Each verb names its permission: `attestation_endorsements`,
  `attestation_reference_values` and `attestation_verifier`
  (`pkg/auth/permissions.go:143`, `:148`, `:153`). The SDK re-exports the
  package in `sdk/go/attestation_appraisal.go` (`NewAttestationAppraiser`,
  `NewAttestationAppraisalStore`, `:48`, `:107`).
- **Transports.** The eight endorsement, reference-value and quote verbs are
  `transport.AttestationAppraisalService`
  (`pkg/api/transport/types_attestation_appraisal.go:27`), part of the
  transport `Client` (`pkg/api/transport/client.go:748`). The server routes
  are REST (`pkg/api/rest/routes.go:530`), gRPC
  (`pkg/api/grpc/service_attestation_appraisal.go:84`) and MCP
  (`pkg/api/mcp/server.go:571`). Each gates on the verb's permission and maps
  the Verifier's errors through `apierrors.AttestationAppraisalClassOf`
  (`pkg/api/apierrors/tables.go:425`). A server with no
  Appraiser answers unavailable. The client transports carry the verbs over
  unix, REST, QUIC, gRPC, MCP and embedded; USB answers `ErrNotSupported`. The
  eight permissions are self-scoped (`pkg/apimodule/module_scopes.go`), like
  the signing-key verbs, because the service binds every call to the
  caller's tenant. See [`api.md`](api.md#endorsements-reference-values-and-quote-appraisal).

## Repository signing keys

A tenant's images and signed CoRIM verify under its release key,
`appraisal.ReleaseSigningKeyID` (`"release-signing"`,
`pkg/attestation/appraisal/signing_keys.go:31`), unless a binding names
another tenant key for the repository (#1697). The
binding changes which key a signature must be by, not which roots a
certificate chains to.

- **Binding.** `SetSigningKeyBinding` (`signing_keys.go:147`) stores a
  `SigningKeyBinding` — repository, key ID, optional backend — in the
  `signingKeys` collection of the same qrdb DAO database `attestation`
  (`pkg/attestation/appraisal/store.go:99`). A repository is an OCI
  repository path of at most 255 bytes (`ValidateRepository`,
  `signing_keys.go:123`). Setting a repository again replaces its binding;
  `DeleteSigningKeyBinding` (`:190`) returns it to the release key.
- **Resolution.** `ResolveSigningKey` (`signing_keys.go:200`) answers with
  the bound key, or with the release key and `Default: true` when no binding
  names the repository. Resolution never fails for an unbound repository.
- **Public keys only.** The Appraiser holds no keys. `WithSigningKeySource`
  (`signing_keys.go:224`) gives it a `SigningKeySource`, and
  `XKMSService.SigningPublicKey` (`pkg/xkms/servicer_signing_keys.go:136`)
  implements it by returning the public half of the tenant key from the
  backend's signer. That works for non-extractable cloud KMS keys too.
- **CoRIM.** A reference-values record that names a `Repository`
  (`pkg/attestation/appraisal/verifier.go:172`, `:191`) verifies under that
  repository's signing key alone (`verifyRepositoryCoRIM`,
  `signing_keys.go:269`), on store (`verifier.go:974`), again on
  appraisal (`verifier.go:2026`, `host.go:166`) and on launch approval
  (`ApproveLaunch`, `verifier.go:2287`). A CoRIM signed by any other
  key is refused with a `*SignerRefusedError` (`ErrSigningKeyRefused`)
  inside a `*ReferenceValuesRejectedError`. Records with no repository still
  verify against the tenant's `reference-signer` endorsements.
- **Images.** `image.VerifierConfig.SigningKeys`
  (`pkg/image/verifier.go:83`) takes a `SigningKeyResolver`;
  `Appraiser.TenantSigningKeys(tenant)` (`signing_keys.go:248`) is one.
  `VerifyImage` resolves the repository's key (`pkg/image/verifier.go:238`) and refuses
  an attestation whose signing certificate carries another key with
  `image.ErrSigningKeyMismatch`. The certificate must still chain to the
  configured roots. Image signers and manifest signers are no endorsement
  kinds: a tenant's images, their provenance and its release list are
  anchored on the tenant's release signing key, and go-quicbaas checks them
  (its row `pq-image-admission`).
- **Signing.** The same key is the default signer.
  `XKMSService.RepositorySigner` (`pkg/xkms/release_signing.go:86`) checks
  `attestation_signing_keys:sign`, resolves the caller tenant's key for the
  repository and returns the tenant-scoped backend's `crypto.Signer`, so the
  private key never leaves the backend. `SignReleaseCoRIM` (`:53`) signs an
  unsigned CoRIM with it through `refvalue.Sign`
  (`pkg/attestation/refvalue/sign.go:59`, COSE_Sign1 with the CoRIM meta
  header). `image.NewRepositorySigner`
  (`pkg/image/repository_signer.go:22`) builds an image signer over it when
  the config names no `Signer`. `sdk/go` re-exports both as
  `SignReleaseCoRIMRequest` and `NewRepositoryImageSigner`.
- **Service and transports.** `XKMSService` serves six verbs (set, get,
  list, delete, resolve, sign) on the caller's tenant. The first five live in
  `pkg/xkms/servicer_signing_keys.go`; `sign` is
  `XKMSService.SignReleaseCoRIM` (`pkg/xkms/release_signing.go`), which SDK
  and `xkmsctl` callers reach through `Client.SignReleaseCoRIM` on any
  transport. Each verb checks its
  `attestation_signing_keys:*` permission in the service as well as at the
  wire gate, so an in-process caller composing through `sdk/go` is refused
  the same way a remote caller is. Changing a binding redirects every later
  verification of the repository, so it needs `:bind`. Reading one tells the
  caller which key signs the repository, so it needs `:get` or `:list`. The
  verbs are served on REST, gRPC, Unix, QUIC, MCP and embedded; see
  [`api.md`](api.md#repository-signing-keys).

## Continuous attestation

A device appraised once, at enrollment, says nothing about the device an
hour later. `pkg/attestation/continuous` re-attests enrolled devices and
publishes each verdict (docs/SPEC.md, row `continuous-attestation`). The composing product runs the
engine in process; no transport serves a verdict verb. A remote re-attest
verb is withheld pending a scope decision, and reading stored verdicts back
is a library call.

- **On demand.** `Engine.Reattest` (pkg/attestation/continuous/engine.go:198)
  draws a fresh 32-byte nonce, asks the `EvidenceSource` for a quote over it,
  sets the request's nonce to the one it issued, and appraises the evidence
  with `Appraiser.AppraiseQuote` (pkg/attestation/appraisal/verifier.go:1151).
- **Bound to the enrolled key.** Before appraisal, `bindDevice`
  (pkg/attestation/continuous/engine.go:288) compares the public key of the
  evidence's AK certificate with the key `EnrolledKeys`
  (pkg/attestation/continuous/engine.go:38) names for the device; a quote
  from another device's key is an unverified verdict.
- **Baseline from the enrolment record.** The engine appraises against the
  reference values `EnrolledKeys.ReferenceValues` names for the device and
  overwrites whatever baseline the collected request names, so a device
  cannot pick another of its tenant's baselines.
- **On a schedule.** `Engine.Run` (pkg/attestation/continuous/engine.go:345)
  makes one `Pass` (pkg/attestation/continuous/engine.go:313) per `Interval`
  tick of an injected `Ticker`: every enrolled device of every tenant the
  `Inventory` lists, once. Tests drive the ticker by hand; nothing sleeps.
- **No silent skip.** A failed collection, a failed appraisal call or
  evidence that fails appraisal is still a `Verdict`
  (pkg/attestation/continuous/engine.go:63) with `Verified=false` and a
  `Cause` (pkg/attestation/continuous/engine.go:78). The cause is one of the
  stable `Cause*` phrases (`collection failed`, `enrolled key not found`,
  `appraisal failed`, `timeout`, ...); backend error text goes only to
  `Config.Logger`, never into a verdict.
- **Stored per tenant.** `Store.SaveVerdict`
  (pkg/attestation/continuous/store.go:104) keeps every verdict in the
  `attestation_verdicts` DAO of the appraisal database, keyed under the
  tenant's scope prefix like the appraisal records;
  `Store.ListVerdicts` (pkg/attestation/continuous/store.go:309) and
  `Store.LatestVerdict` (pkg/attestation/continuous/store.go:412) read one
  device of one tenant only; the latest is the newest appraisal by `At`,
  not the last write. The composing product builds the store on its
  own DAO factory (sdk/go `NewAttestationVerdictStore`); no go-xkms host
  opens it.
- **Published.** Every `Publisher` receives each stored verdict. What a
  consumer does with it (admit, quarantine, remediate, disconnect) is
  outside xkms; this package names no consumer.
- **Which devices it is for.** The engine is the pull loop for a device that
  runs nothing of this stack. A device that runs a daemon of it submits its
  own rounds (SPEC row `attestation-keeper`). The composing product supplies
  the device list and the way to each device; go-xkms holds no inventory and
  carries no source.
- **Planned** (`docs/plans/2088.md`): a quote fetched over a TLS connection
  is bound to that connection, and the result says whether it was; one
  collection per device at a time; a pass at start; an interval per tenant.

## Signed per-layer attestation results

`pkg/attestation/results` turns an appraisal into signed attestation
results (RFC 9334 section 8.4), one per attester layer the appraisal
covered, and one more for a cloud provider's identity document that came
with the evidence:

| Layer | Checks it rests on | Trust-vector claims |
|-------|--------------------|---------------------|
| `hardware` | `ek-certificate`, `ak-certificate`, `android-key-attestation` | `hardware`, `instance-identity` |
| `boot` | `quote`, `event-log`, `baseline`, `launch-log`; `ima-log` too when the IMA list was judged or is forged | `instance-identity` (quote), `executables` (event log, baseline, launch log, IMA list), `configuration` (baseline) |
| `firmware` | `quote`, `event-log`, `baseline`; issued only when the appraisal made firmware stage or UEFI firmware claims | as for `boot`, without the launch log and the IMA list |
| `os` | `ima-log`; issued whenever the evidence carried an IMA measurement list | `executables` |
| `node` | none: the [provider document](#placement-from-a-provider-document); issued last, whenever a quote came with one | `sourced-data`, for a document that did not verify; none for a verified one |
| `vm` | the six steps of [vTPM layer appraisal](#vtpm-layer-appraisal) | `hardware` (the host's result), `instance-identity` (steps 2 to 4), `executables` and `configuration` (step 5) |

Planned (`docs/plans/2625.md`): the `boot` layer rests on the log replaying to
its register (`measurement-log`), and not on the listing of the log's entries.

Each result carries:

- **a trust vector** of claims valued by tier: 0 makes no claim, 2
  affirms (the check passed), 32 warns (the evidence was absent, so the
  check could not judge), 96 contraindicates (the evidence was present and
  wrong). A skipped check makes no claim. The result's `status` is the
  worst tier of its claims;
- **a class**, the attester class of the evidence format (`tpm2` or
  `android-key-attestation`), or `provider-document` for the `node` result;
- **a basis**: the layer's checks with their outcomes and the
  endorsements and reference values they used (trust anchor, boot state;
  reference values name, manifest ID, signer, baseline source). The
  `firmware` and `boot` results also carry their stage claims (`stages`) and
  UEFI claims (`uefi`), and the `os` result its IMA measurements and policy
  exceptions.

`results.Issuer` signs each result as a compact JWS of type `ar+jwt`
with the Verifier's key; the algorithm is a `pkg/cryptoagility` signature
name mapped to its JOSE `alg` (ES256/384/512, EdDSA, PS/RS256-512; ML-DSA
is refused until the JWS signer implements it). A result is valid for
five minutes by default (`WithLifetime`). `results.Verify` checks the
signature under the expected algorithm, the type, the validity window and
that `status` matches the vector.

The JWS protected header carries `kid`, the id of the key version that
signed the result: the unpadded base64url SHA-256 of the public key's DER
SubjectPublicKeyInfo, the same form the session signing key's JWKS
publishes (`jwk.SPKIKeyID`; `results.KeyID(pub)` derives it). The issuer
reads the key's current public key before each signature, so after the
results key rotates every later result names the new version, and a
result whose `kid` does not name the key that signed it is never issued.
A relying party that keeps the public key of each version it trusts
verifies with `results.VerifyWithKeys(token, keys, alg, now)`, which picks
the key the `kid` names (`ErrUnknownKey` when none does) and runs the
checks `Verify` runs; a result without a `kid`, issued before results
carried one, is tried against each key. `results.Verify` with one public
key still works and ignores the `kid`.

An `Appraiser` built `WithResultIssuer(issuer)` issues the results after
each `AppraiseQuote` and returns them in `AttestationResult.Results`,
hardware first. A result it cannot sign fails the appraisal call rather
than returning an unsigned verdict. Without an issuer no results are
issued.

xkmsd builds the issuer from the `attestation.results` section of its
configuration and hands it to the composed appraiser
(`compose.Deps.ResultIssuer`):

```yaml
attestation:
  results:
    issuer: xkms-verifier            # the "iss" of every result
    backend: pkcs11                  # optional; the default backend when empty
    key_id: verifier-results         # the key's name in that backend
    signature_algorithm: ECDSA-SHA256
    lifetime: 5m                     # optional; 5m by default
```

The result-signing key is configured by reference, never as a file: it is
a system key in one of xkmsd's key store backends, and every result is
signed through that backend's `crypto.Signer`, so the private key never
enters xkmsd's memory from a file and a core dump or a readable file cannot
leak it. Each result signature is admitted as a `Sign` call is: the key is
resolved again, checked against its key state and its key policy for the
sign operation, and signed with its current version. A results key that is
disabled, revoked or outside its policy after startup signs no further
result.
`issuer`, `key_id` and `signature_algorithm` are all required once
the section is present. A key the backend does not hold, or one that does
not fit the algorithm (an Ed25519 key under `ECDSA-SHA256`, a P-384 key
under `ECDSA-SHA256`), stops startup: `NewIssuer` signs and verifies one probe
payload before it returns. The probe is signed through the key store as a
result is, so a results key already disabled, revoked or outside its
policy at startup also stops startup (fail closed), with the key's
refusal (for a disabled key, its `keypolicy.KeyUnavailableError`) in the
error. Without the section the Verifier appraises as
before and issues no results.

The crypto policy governs `signature_algorithm`, under the use
`signed-document`, when the caller of `AttestationConfig.ResultIssuer`
(`pkg/config/attestation_results.go`) passes the operator's and the
tenant's policy. An algorithm outside a policy, or one a policy has retired
for new use, is refused with `ErrNoAllowedAlgorithm` before the probe, so
the key signs nothing. An invalid policy is refused with `ErrInvalidPolicy`.
Both errors are wrapped in `ErrAttestationResults`. The policy is asked when
the issuer is built, not for each result it signs. xkmsd passes none yet, so
its algorithm is checked against the key only.

## vTPM layer appraisal

A virtual TPM (vTPM) is a TPM a hypervisor emulates for a VM. Its keys are
software keys of the host, so a vTPM quote says only as much as the host
that runs it. `pkg/attestation/vtpmappraisal` (#3089) appraises a vTPM
together with its host and signs the result as a `vm` layer result.

### Root class from certificates

Every TPM quote result names what its keys are rooted in,
`AttestationResult.RootClass` (`claims.RootClass`,
`pkg/attestation/claims/rootclass.go`), strongest first:

| `root.class` | Evidence |
|---|---|
| `hardware-rooted` | The EK certificate chains to a manufacturer root, a tenant `ek-root` endorsement that is not a withdrawn platform root |
| `platform-rooted` | The EK certificate chains to the endorsement intermediate, without the virtual policy |
| `virtual` | The AK or EK certificate carries the virtual TPM policy |
| none | No EK certificate tied to the AK, or one that chains to none of these |

`Appraiser.AppraiseQuote` sets the class from certificates only; no other
request field can set or raise it. The EK certificate arrives as
`AppraiseQuoteRequest.EKCertificatePEM`, and it counts only when the AK
certificate names it: the AK's SAN `permanentIdentifier` is the SHA-256 of
the EK certificate. The class is set only when the AK certificate check
passes. The virtual policy is tested first, so a certificate with the
virtual policy OID gives `virtual` whatever it chains to. The endorsement
intermediate reaches the Appraiser through
`appraisal.WithEndorsementIntermediate` (sdk/go
`WithAttestationEndorsementIntermediate`). The virtual policy OID is
`evidence.OIDVirtualTPMPolicy` (1.3.6.1.4.1.29377.101.30,
`pkg/attestation/evidence/virtual.go`). gRPC carries both: the request's
`ek_certificate_pem` and the result's `root_class` (`pbconv` maps them).

The `hardware` and `boot` layer results carry the appraisal's class as
`root.class`. A `virtual` appraisal yields no `hardware` layer result.
Tokens signed before `root.class` existed still verify.

**Upgrade note: `hardware` is `warning` without an EK.** The `hardware`
layer affirms its `hardware` claim only when the appraisal set a root
class, which needs an EK certificate the AK names. A TPM quote appraised
without one, as every caller that sends no `EKCertificatePEM` does
(`xkmsctl attestation appraise` among them), now signs `hardware:
warning`, and the layer's status is `warning`. A relying party or release
condition that requires an affirming `hardware` layer refuses such a
result after the upgrade: send the EK certificate with the quote to keep
it affirming.

### What the appraisal takes

`Appraiser.Appraise(ctx, *Evidence)` needs a results store (`Results`),
the quote Appraiser (`Quotes`, whose tenant `ek-root` and `ak-root`
endorsements are the anchors), the `EndorsementIntermediate`, the result
`Issuer` and a `GenerationSource`; without the first four it returns
`ErrAppraiserConfig`. `Evidence` carries the tenant, the host's AK certificate with its
intermediates (`HostAKChain`), the host's EK certificate, the host's binding quote (`Binding`), the vTPM's EK and AK
certificates with their chains, the VM quote (`Quote`), the verifier's
nonce, the call's `keyrelease.Params` and the name of the VM's reference
values.

### The six steps

Each step needs the one before it; the first refusal ends the appraisal.
The errors are in `pkg/attestation/vtpmappraisal/errors.go`, each wrapped
with its cause.

| # | Check | Refused with |
|---|---|---|
| 1 | The host's own result: the latest stored result of exactly the host AK certificate (`Results.Latest`) is verified, has passing `ak-certificate`, `quote`, `event-log` and `baseline` checks (a host appraisal that skipped its boot event log signs no vm result), no absent or forged check and no cryptographic failure, and is at most `MaxHostResultAge` old (`DefaultMaxHostResultAge`, 10 minutes). The host AK certificate chains again at this appraisal, through the delivered intermediates the platform trust-root store has not withdrawn, to the tenant's `ak-root` anchors it has not withdrawn, so a withdrawal after the host's appraisal stops the next VM result. The host EK certificate chains to the tenant's `ek-root` anchors, was not issued by a TPM endorsement intermediate the tenant's records revoke at this appraisal, has no virtual policy, and is the one the host AK names | `ErrHostResultMissing`, `ErrHostNotVerified`, `ErrHostAKCheckMissing`, `ErrHostQuoteCheckMissing`, `ErrHostEventLogCheckMissing`, `ErrHostBootCheckMissing`, `ErrHostNotAffirming`, `ErrHostResultTooOld`, `ErrHostAKRefused`, `ErrHostEKMissing`, `ErrHostEKRefused`, `ErrHostEKRevokedIntermediate`, `ErrHostIsVirtual`, `ErrHostEKNotOfHostAK` |
| 2 | The vTPM's EK certificate chains to the endorsement intermediate, carries the virtual policy, and its subject `vm:<id>@host:<digest>` names the host of step 1: the digest is the SHA-256 of the host EK's SubjectPublicKeyInfo (`evidence.HostEKDigest`) | `ErrVTPMEKMissing`, `ErrVTPMEKIssuer`, `ErrVTPMEKManufacturerRooted`, `ErrVTPMEKNotVirtual`, `ErrVTPMEKSubject`, `ErrVTPMEKOtherHost` |
| 3 | The vTPM's AK certificate chains to the tenant's `ak-root` anchors, carries the virtual policy, and names the vTPM EK certificate as its permanent identifier | `ErrVTPMAKMissing`, `ErrVTPMAKRefused`, `ErrVTPMAKNotVirtual`, `ErrVTPMAKNotOfEK` |
| 4 | The host's binding quote verifies under the key of the host AK certificate whose stored result step 1 read, over the binding digest of the nonce and the vTPM AK; the host TPM has not been reset or restarted since its stored result, and the quote's clock is not older than it | `ErrBindingHash`, `ErrBindingQuoteMissing`, `ErrBindingQuoteRefused`, `ErrHostRestarted`, `ErrBindingQuoteStale` |
| 5 | The VM quote, through `Appraiser.AppraiseQuote` under the vTPM AK certificate and the nonce, against the named reference values; then the vTPM state generation from the `GenerationSource` by `VMRef`: the tenant, the host EK digest of step 2 and the VM ID, so a VM of the same ID on another host or of another tenant is another VM | `ErrReferenceValuesMissing`, `ErrVMQuoteRefused`, `ErrVMRegisterNotInReferenceValues`, `ErrGenerationSourceMissing`, `ErrGenerationUnknown` |
| 6 | The signed `vm` layer result, linked to the host's result and never above it | a result the issuer refuses (`results.ErrInvalidResult`) fails the call |

**The binding digest.** Step 4 uses the one binding digest of the
attested key release, `keyrelease.VTPMBindingDigest` (contract §3): a hash
over the label, the encoded parameters, the nonce and the vTPM AK's
SubjectPublicKeyInfo, padded with zeros to 64 bytes. SNP and TDX report
data carry the 64 bytes. A TPM quote's qualifying data is bounded by the
TPM's largest digest, so the host's quote carries
`keyrelease.VTPMQuoteQualifyingData`: the hash of the 64 bytes with the
hash of the register bank the quote selects. The bank is read from the
quote before its signature is checked, and the signature covers it.
`ErrBindingHash` is a binding hash name the digest does not compute.

**The generation record.** `GenerationRecords`
(`pkg/attestation/vtpmappraisal/generations.go`) is the `GenerationSource`
over the Verifier's database (`appraisal.DatabaseName`, entity type
`vtpm_generations`), so an appraisal on any member reads what the vTPM's
host wrote. A record is keyed by the whole `VMRef`.

| Method | Rule |
|---|---|
| `Record` | Writes by compare-and-swap and judges a write that lost again until its context ends, so of concurrent writers the highest generation stays. A context that ends first is `ErrGenerationStore` with the context's error, and nothing was written. The recorded generation is accepted again; a lower one is `ErrGenerationRollback` |
| `Generation` | No record is "not found". A record of another format version, or with no generation, is `ErrGenerationRecordFormat`, and a failed read is `ErrGenerationStore`; step 5 refuses each with `ErrGenerationUnknown` |
| `Forget` | Removes the record it read, whatever its format version, for whatever deletes the vTPM's state: a VM made again under the same ID starts at generation 1, which `Record` would otherwise refuse. A record that another call removed first is no error; one that changed since the read stays, and the error is `ErrGenerationStore` |

Generation zero, and a `VMRef` without a tenant, a host EK digest or a VM
ID, or with a tenant or VM ID that is not UTF-8, is `ErrGenerationInvalid`. The records do not authenticate their
caller: the `VMRef` must come from the host's own TPM and tenant, never
from a request. Nothing in `xkmsd` writes the records yet.

### The `vm` layer result

`results.Issuer.IssueVM(tenant, appraisalID, r)` signs the result. Beside
the fields every layer result has, it carries:

| Field | JSON | Value on this path |
|---|---|---|
| `RootClass` | `root.class` | `virtual` (`IssueVM` refuses any other) |
| `VTPMBoundary` | `vtpm.boundary` | `hypervisor` |
| `VTPMGeneration` | `vtpm.generation` | the generation of step 5 (zero is refused) |
| `HostClass` | `host.class` | `none` |
| `HostResult` | `host.result` | the host result's tier |
| `Basis.HostAppraisal` | `basis.host-appraisal` | the identifier of the host's appraisal |

The value sets are defined once in `pkg/attestation/claims/rootclass.go`:
`vtpm.boundary` is `hypervisor`, `in-guest-svsm`, `in-guest-software` or
`paravisor:<provider>`; `host.class` is `none`, `sev-snp`, `tdx` or
`arm-trustzone`. `IssueVM` refuses, with `ErrInvalidResult`, a result
without an appraisal identifier, of another layer, with another root
class, an unknown boundary or host class, or no generation; and a
`hypervisor` result, or any result naming a host result, without a valid
`host.result` and `Basis.HostAppraisal`. Boundary and generation are not
inputs of `Evidence`; the appraisal sets them.

**Never above the host.** `IssueVM` sets the trust vector's `hardware`
claim to the host's tier and the status to the worst claim, so a `vm`
result cannot be better than the host result it rests on. A result that
names no host result (an in-guest boundary) signs no `hardware` claim;
the caller's own is never taken. Steps 2 to 4
affirm `instance-identity`; step 5 affirms `executables` and
`configuration`.

**One appraisal identifier.** `jti` is `<appraisal identifier>.<layer>`
for every layer result. `Issuer.Results` takes the identifier from the
appraisal's `ID` and draws one only when it is empty; the `vm` result uses
the identifier of the VM quote's appraisal of step 5, so its `jti` is
`<identifier>.vm`. `vtpmappraisal.Result` returns the signed fields, the
host's subject and appraisal time, the VM ID, the `jti` and the compact JWS
(`Token`).

`jti` names the appraisal layer, not the token: it is not unique per
token. Signing the results of one stored appraisal again gives new tokens
with the same `jti`. A consumer that keeps a replay or one-time-use cache
keys it on the compact JWS or its signature, not on `jti`. go-xkms reads
an attestation result's `jti` only to find the stored appraisal it names
(`appraisal` result lookup by layer), never as a replay key.

A key release refuses a result below its `min_root_class` (default
`platform-rooted`, never `virtual`) or a `virtual` result whose boundary
is not in `vtpm_boundaries`, with `keyrelease.ErrReleaseClassRefused`
(see `docs/attested-key-release/engineering.md`). Serving `ReleaseKey` on a
vTPM quote, with the host's binding quote in `Bindings` and this
appraisal as its production caller, is planned ([plan 3089](../plans/3089.md), slice `vtpm-key-release`) and not
built yet; no verb calls `Appraiser.Appraise` today.

## Claim registry

SPEC row `attestation-results` (#2820) names the claim registry as one of
the pieces that come first. `pkg/attestation/claims` (#2793) is that
registry: the one list of claim names evidence, appraisal results and
manifests may carry. `registry.json`, embedded and versioned, gives each
claim its value type, its layer, the classes it may carry, its
disclosure levels and whether it is mandatory.

- **Classes.** `measured` (recorded by a measuring root), `verified`
  (checked by the appraiser), `endorsed` (vouched for by a signer) or
  `declared` (asserted by whoever supplied it). `Check(name, class)` refuses
  a class the claim does not allow, and refuses a name the registry does not
  know in every class, `declared` included.
- **Reserved prefix.** Names that begin with `declared.` are reserved for
  signed declarations (SPEC row `manifest-declarations`, #3502, not built
  yet), which are never registry claims. A registry that names a claim under
  the prefix is refused at load, and `Check` refuses such a name for every
  class.
- **Disclosure.** Each claim has a default level and a floor, the widest
  level policy may open it to, from the widest to the narrowest: `public`,
  `member`, `customer`, `party`. The floor never sits above the default.
- **Mandatory claims.** Every claim states `mandatory` as an explicit
  boolean; an omitted or null member is refused at load. `mandatory` is
  registry metadata about the evidence claim. It does not define the fields
  of the signed result payload: `pkg/attestation/results.Result` carries a
  trust vector, a class and its basis, not the claims marked mandatory
  (`ak_certificate_pem`, `quote`, `pcrs`, `nonce`), and a consumer must not
  refuse a signed per-layer result for lacking them.
- **Names follow the producers.** A claim is registered under the name its
  producer serializes: the AK chain is `ak_certificate_pem`, as the
  appraisal request and the peer evidence transport carry it; the nonce is
  `verified`, since the appraiser checks its binding to the signed quote;
  the signed manifest's `manifest_id`, `profile`, `signer`, `not_before` and
  `not_after` are `endorsed`; the HSM's security-event record is a
  `firmware`-layer claim about the device.
- **Module validation.** `module.validation` (layer `properties`) says that a
  key's module holds a FIPS 140-3 or Common Criteria certificate. Its class is
  that of the tie to the certificate: `measured`, from the model and firmware
  version of an endorsement-key certificate, or `endorsed`, by a provider.
  `validationregistry.Check` (`pkg/attestation/validationregistry`) refuses a
  claim without a certificate number or a tie, and one whose record is absent,
  not `active` or past its sunset date. The record counts as active through
  its sunset day, in UTC. `MeasuredTie` makes the `measured` tie: it refuses an
  endorsement-key certificate whose root class is not `hardware-rooted`, one
  that does not state the model and the firmware version once each in a single
  `directoryName` of its subject alternative name, one whose subject
  alternative name is malformed (an element that is no general name, a
  general name that is constructed where its kind is primitive or the reverse,
  or a `directoryName` that is not encoded correctly), and a model and firmware
  version that are not, exactly as the certificate writes them, one of the
  record's tested versions. `Check` compares a `measured` tie again with the
  record it looks up, so a tie to a version that the record no longer lists is
  refused. `EndorsedTie` makes the `endorsed` tie and refuses a blank provider;
  an `endorsed` tie is not compared with the tested versions. Nothing produces the claim yet, and the
  signed registry that holds the records is not built (#3499).
- **Placement claims.** `infrastructure_provider`, `region`, `zone` and
  `instance_family` say where a cloud instance runs. They are `node`-layer
  claims and `endorsed` only: the provider that signed the instance's
  identity document vouches for them, no hardware evidence measures them,
  and an instance's own word for them is refused. They are `customer` by
  default, and policy may open them to `member`. An appraisal states them
  from a verified provider document only; see
  [Placement from a provider document](#placement-from-a-provider-document).

The loaded registry is not exported: `Lookup`, `ByLayer` and `Check` read
it and hand out copies, so a caller cannot change what `Check` allows.

## Placement from a provider document

A quote can come with the identity document a cloud provider signed for the
instance (`AppraiseQuoteRequest.ProviderDocument`, JSON `provider_document`).
`AppraiseQuote` verifies it with `pkg/attestation/placement` and reports it in
`AttestationResult.Placement` (`placement`): an `outcome`, a `detail` when the
outcome is not `pass`, and the placement claims the document states. A claim it
does not state is absent.

- **Bound to the quote.** With a document the quote's qualifying data is
  `placement.Binding` over the nonce and the document, in the hash of the
  register bank the quote selects, as in the attested key release. The machine
  that signed the quote therefore held this document when it answered this
  nonce. A quote bound to another document, or to the plain nonce, fails the
  `quote` check. Without a document the qualifying data stays the plain nonce.
- **After the quote only.** The document is judged once the `quote` check has
  passed. Otherwise the outcome is `absent` and no claim is stated.
- **Never part of the verdict.** The document's outcome is no check. It changes
  neither `verified`, `cryptographic_failure` and `checks` nor the platform and
  root class: a document the provider did not sign leaves a verified platform
  verified, and a genuine one lifts nothing.
- **Keys are cached, never fetched.** `appraisal.WithPlacementKeys` hands the
  Appraiser the provider keys the host keeps current. Without current keys, or
  without the option, a document is refused with the outcome `absent` and
  `placement.ErrKeysUnavailable` named in the detail.

- **Signed as a result of its own.** With a result issuer, an appraisal that
  carries a placement signs one more result: layer `node`, class
  `provider-document`, with the members `placement` and `endorser`, the
  provider that vouches for the claims. It never affirms. Its status is `none`
  for a verified document, `contraindicated` for a forged one and `warning` for
  one that could not be judged (`absent`); the last two carry neither a claim
  nor an endorser. The other layers' results are the same with and without a
  document.

Google Cloud's instance identity token is the one document verified today.
xkmsd configures no provider keys and gRPC does not carry the new members of
the request and the appraisal result yet ([plan 3497](../plans/3497.md)).

## Where the Verifier runs

The Verifier runs in four ways, over one record of each device (SPEC row
`attestation-verifier-nodes`). None of them needs a cluster.

| Way | What runs | Where the record is |
|---|---|---|
| Embedded | the library, in a host process | the host's go-qrdb node |
| Standalone | an xkmsd | that xkmsd's node |
| Clustered | every member of a Raft cluster | the replicated store; every member reads and writes it |
| Beside any of the three | `xkms-verifierd`, one process, on a machine or in a container of its own | the control plane's store, used as a client |

`xkms-verifierd` is planned (`docs/plans/4106.md`). It serves attestation and
nothing else, keeps nothing on its own disk, and signs results with a key of
its own under a certificate of the deployment's CA, of the profile
`attestation-result`.

In every way a device's Challenge and Submit travel on one TLS 1.3 connection
that ends in the Verifier's process, because the quote is bound to that
connection. A load balancer or a Kubernetes service in front of a Verifier
passes TCP through; an ingress or a proxy that ends TLS does not work.

A machine with no control plane that is to be a Verifier is a standalone
xkmsd.

## What this feature deliberately does not do

- **It does not generate attestations.** `AttestKey` and
  `types.AttestingKeyProvider` are a key-provider capability, documented in
  [`key-management`](../key-management/), [`tpm2`](../tpm2/) and
  [`pkcs11-backend`](../pkcs11-backend/).
- **It does not decode Android's attestation extension itself** —
  `pkg/attestation/android.ParseKeyAttestation` does, and `invariants.go`
  calls it only to read the challenge field.
- **It does not implement the attested-peer quote-to-verdict primitive** —
  that is `pkg/attestation/peer`, a different verifier for a different
  question ("is the live TLS peer currently attested"), documented in
  [`attested-peer`](../attested-peer/).
- **It does not distribute or fetch trust anchors** — `pkg/attestation/truststore`
  loads what the operator configured (embedded well-known roots or local PEM
  files); nothing here walks AIA or ships vendor roots.
- **It does not appraise hosts or containers over a transport.** The
  transports carry quote appraisal only. `AppraiseHost` and
  `AppraiseContainer` are called in-process by the embedder that admits the
  host or launches the container. Serving the host appraisal is planned
  (`docs/plans/2625.md`); a container's evidence stays with the node that
  launched it.
