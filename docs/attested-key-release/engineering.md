# Evidence and key-release protocol

> **Status: NORMATIVE** · Scope: go-xkms, and every caller of key release in go-quicbaas and go-trusted-platform · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

The contract of SPEC row `attested-key-release`: how a caller proves its state to go-xkms and receives a key. `confidential-vm-appraisal`, `attested-workload-identity`, `attested-cluster-join`, `luks-key-release` and `image-key-wrap` use the same evidence envelope, challenge and decision. Identifiers marked **new** are defined by this row and do not exist before it; every other identifier exists in go-xkms.

What is built today: `pkg/keyrelease` (`Releaser`, `ChallengeStore`, the binding digests, the wrapping, the audit event and the errors of section 10), `keypolicy.ReleaseCondition`, the format registry `pkg/attestation/format` and the collateral cache `pkg/attestation/collateral`. The verbs of section 6 are on no transport yet, and `sdk/go` has neither the verbs nor the envelope of section 2. `keyrelease.Releaser.ReleaseKey` is called in process.

## 1. Roles

RFC 9334 terms.

| Role | Who | Does |
|---|---|---|
| Attester | The node agent on a node; inside a confidential VM, the guest through `pkg/enclaveprovider/confidentialvm` | Produces Evidence over the Verifier's nonce and a recipient public key |
| Verifier | go-xkms (`pkg/attestation/appraisal`) | Appraises Evidence against Endorsements and Reference Values and writes an Attestation Result |
| Relying Party | go-xkms when it releases a key or issues a certificate; the SDN when it admits a port; an auditor through the attestation API | Applies a policy to the Attestation Result |
| Endorser | The hardware vendor (TPM manufacturer, AMD, Intel) | Supplies the chains held as trust roots |
| Reference Value Provider | The tenant's release pipeline | Signs CoRIM documents with the tenant's release signing key |

Model: **background check** for key release. The caller sends Evidence to go-xkms in the release call; go-xkms appraises and decides in that one call, and no other party sees the Evidence. The stored Attestation Result is then a **passport** inside its validity (section 7): certificate issuance and port admission act on the result's identifier without new Evidence.

go-xkms is the only Verifier. go-qrdb, go-quicbaas and go-trusted-platform carry Evidence and results; none of them verifies a quote, a report or a chain.

## 2. Hardware classes and Evidence

The platform classes are a registry (`pkg/attestation/format`), not a list fixed in the protocol. A class is data (its name, its trust-anchor purpose, its reference-value register names) plus one registered implementation of the Verifier's format interface; `tpm`, `sev-snp`, `tdx` and `trustzone` are the entries this contract ships with, and no entry names a board or a vendor product. A new hardware platform is a new entry and its implementation, with no change to the verbs, the envelope or the decision. ACME `device-attest-01` verifies through this registry. The server registers `tpm`, `dice`, `xkms-launch-log` and the Android key format today (`pkg/compose/attestation_formats.go`), and names the class of `dice` `dice`; `tpm-quote`, `sev-snp-report` and `tdx-quote` have no entry in it yet. What a build accepts is what its registry holds: a class with no registered implementation is refused with `ErrReleaseClassUnsupported`. The Verifier writes the class into the result; a caller never states its own class.

Every format implementation passes one conformance test: nonce binding, anchor validation, replay rejection, wrong-device rejection.

| Class | Evidence format (`Evidence.Format`) | Evidence body | Measurement log | What binds the recipient public key |
|---|---|---|---|---|
| `tpm` | `tpm-quote` (**new** name for the existing quote appraisal input) | The fields of `AppraiseQuoteRequest`: AK certificate chain, `TPMS_ATTEST`, signature, PCR values, TCG event log | The node measurement log of go-quicbaas `measured-launch`, whose entries replay to the launch register in the quote | The recipient key is a TPM key certified by the quoting AK: the caller sends its `TPM2B_PUBLIC`, the `TPMS_ATTEST` of the certification and the AK's signature over it |
| `sev-snp` | `sev-snp-report` (`FormatSEVSNPReport`) | The 1184-byte attestation report and the certificate table the host supplied | The node measurement log, replaying to a register the guest owns: a vTPM whose attestation key the report binds | `REPORT_DATA` equals the binding digest of section 3 |
| `sev-snp` with a bound vTPM | `sev-snp-report` plus `tpm-quote` in `Evidence.Bindings` | The report, and a quote from the guest's vTPM | As above | `REPORT_DATA` binds the vTPM attestation key (section 3); the recipient key is certified by that key as for `tpm` |
| `tdx` | `tdx-quote` (`FormatTDXQuote`) | The TD quote | The node measurement log, replaying to the runtime measurement registers in the quote | `REPORTDATA` equals the binding digest of section 3 |
| `trustzone` | `dice`, and a hardware-root format registered by `hardware-root-endorsement` | The DICE certificate chain with UCCS claims, as in ACME `device-attest-01`, or the registered format's body | none | Not a release target: a device of this class enrols and is appraised, and `ReleaseKey` refuses it with `ErrReleaseClassUnsupported` |

The envelope every caller sends (**new**, in `sdk/go/evidence`):

| Field | Type | Meaning |
|---|---|---|
| `Format` | string | One of the format names above |
| `Body` | bytes | The format's body, unchanged from the hardware |
| `Log` | bytes | The measurement log covering the launch register, in the encoding `measured-launch` writes; each entry names its digest algorithm |
| `Version` | integer | The envelope format version, 1. A Verifier refuses a version it does not know |
| `Bindings` | list of `{Format, Body}` | Further evidence the body binds: the vTPM quote under an SNP report, the host's binding quote of a vTPM attestation key (a `tpm-quote`), the key certification of a `tpm` recipient key |

A host-driven quote of a guest's software TPM is not Evidence of the guest: the Verifier refuses a `tpm-quote` whose AK chain ends in a virtual TPM endorsement unless a host's binding quote of that key in `Bindings` is appraised as affirming: the host's own stored result affirms, and the host's TPM quotes, with the qualifying data of section 3, the release nonce and the vTPM attestation key. A report in the same envelope that binds that key does not take its place for a `tpm-quote`: binding by SNP or TDX report data belongs to the confidential-VM path (the `sev-snp` row with a bound vTPM above, SPEC `confidential-vm-appraisal`), whose result is not a `tpm-quote` result.

## 3. Freshness and key binding

- `ReleaseChallenge` returns a 32-byte random nonce. It is single use: a `ReleaseKey` that reaches step 3 of section 7 consumes it, whatever the outcome; a refusal at step 1 or 2 leaves it unused. An unused nonce expires after the configured challenge lifetime (default 5 minutes, `DefaultChallengeLifetime`).
- TPM: the nonce is the quote's qualifying data, as `AppraiseQuoteRequest.Nonce` requires today.
- Confidential VM: the report data is the binding digest `H("xkms-key-release-v1" ‖ P ‖ nonce ‖ SPKI)`, where `H` is the binding hash, `P` is the canonical encoding of the call's algorithm parameters (the binding hash name, the number of suites, then the caller's suite offer in order; each name is preceded by its length, and the lengths and the count are 16-bit big-endian integers) and `SPKI` is the DER SubjectPublicKeyInfo of the recipient key. A digest shorter than the 64-byte field is right-padded with zeros. The domain strings are ASCII with no terminator.
- vTPM binding: there is one vTPM binding digest, `keyrelease.VTPMBindingDigest`: `H("xkms-vtpm-binding-v1" ‖ P ‖ nonce ‖ SPKI of the vTPM attestation key)`, right-padded with zeros to 64 bytes. The padded 64 bytes are its only form. It has two carriers: SNP and TDX report data carry the 64 bytes (the confidential-VM path); a host's TPM binding quote carries, as qualifying data, the hash of the 64 bytes with the hash of the register bank the quote selects (`keyrelease.VTPMQuoteQualifyingData`), because a TPM bounds qualifying data by its largest digest and the 64 bytes may not fit. A SHA-1 bank is refused.
- Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)): the binding hash is named in the challenge response (default `SHA-512`), and because `P` is inside the digest, a changed hash name or suite offer fails the binding.
- The recipient key is of the type the offered suites' key-encapsulation mechanisms need, generated by the caller for one release and held in a go-enclave handle. It is never reused across releases.
- Evidence older than the key policy's `MaxEvidenceAge` is refused even with a valid nonce (the age is measured from the nonce's issue). Planned (row `identity-standing`): that age may be shorter than `freshness` and never longer; a longer one is refused at the policy write.
- Evidence with no production time is refused as stale unless its binding is the confidential-VM binding digest, which covers the nonce: a TPM quote's key binding does not, so it must carry a production time.
- On the TPM path the suite offer is the appraisal's report, which the key binding does not cover; the build seals with one suite, and negotiation moves to the bound paths before it seals with a second.

## 4. Reference values, endorsements, collateral

| Thing | Where | Signed by | Notes |
|---|---|---|---|
| Reference values | The per-tenant reference-values store (`pkg/attestation/appraisal`, `PutReferenceValues`), replicated in go-qrdb | The tenant's release signing key (`release-signing-key`), verified as a `reference-signer` endorsement | Signed CoRIM. A measurement key is a PCR index or a named register: `snp-measurement`, `snp-host-data`, `tdx-mrtd`, `tdx-rtmr0` to `tdx-rtmr3`; a set with an unknown register name is refused when it is read. An SEV-SNP set names the vendor `AMD` and the model `SEV-SNP` or `SEV-SNP/<product>`; one reference triple must match as a whole, and a minimum SVN is accepted only under a product model |
| Launch measurements of a release | The same store, named by the release | The same key, by the build that produced the image | The digests a release condition lists in `LaunchMeasurements` |
| Vendor roots | The purpose-classified root store (`pkg/attestation/truststore`) | The vendor | Purposes exist for TPM, Android and IDevID roots, and `vm-vendor` for the AMD and Intel roots |
| Collateral (VCEK and VLEK certificates, TCB info, quoting-enclave identity, revocation lists) | A per-tenant cache in memory (`pkg/attestation/collateral`) | The vendor | Fetched by the host through an injected fetcher. Appraisal reads the cache and makes no network call; missing or expired collateral is `ErrCollateralUnavailable`, never a pass. AMD publishes a revocation list only for the ASK and ASVK, signed by the ARK, and that list is required; the cache and the SEV-SNP appraisal also require a list, signed by its issuer, for any further intermediate and for a report-signing certificate that is not a VCEK issued by the product's ASK or a VLEK issued by its ASVK, directly below the ARK. AMD publishes none for a VCEK or VLEK, so a revoked report-signing certificate is not detected by a list. The published ASK and ASVK certificates do not carry the CRL Sign key usage, so a list signed by one of them is refused, not enforced, and the evidence with it, until the list is removed from the cache; a list, AMD's or Intel's, is enforced only when its issuer carries the CRL Sign key usage, and an issuer with no Key Usage extension does not. A list that may leave a revoked certificate out, a delta list, one with a limited scope (an issuing distribution point) or one with a critical extension the appraisal does not evaluate, on the list or on any of its entries, is refused |

A reference value is used only if its signature verifies at appraisal time. Every SEV-SNP launch measurement of a triple must state its own minimum security version in that signed triple, with its reserved bytes zero, and the minimums must not all be zero: otherwise the triple accepts no report, and a policy's TCB floor only raises the signed minimum. The triple's environment model must name the AMD product, `SEV-SNP/<product>`, for example `SEV-SNP/Milan`. No golden value ships in go-xkms.

## 5. The release condition

A field of the key's policy record (`keypolicy.Policy`): `Release *ReleaseCondition`. A key with no release condition is never returned by `ReleaseKey`.

| Field | Type | Meaning | Empty means |
|---|---|---|---|
| `PlatformClasses` | list of class names | The result's platform class must be one of these | refused at policy write: at least one class is required |
| `ReferenceValues` | list of names | The result must have been appraised against one of these stored reference values | refused at policy write |
| `LaunchMeasurements` | list of digests | Each must appear as a launch entry in the measurement log the evidence covers. A condition stored with `{name, digest}` pairs under the same key still loads, keeping the digests, each once, but releases nothing until its owner rewrites the measurements as digests: each pair named the measurement its digest had to equal, which a digest matched against any launch entry no longer checks. A condition is written back in the bytes it is stored in until it changes, also into a record that is stored in another JSON spelling, and a guarded write of the stored record (a usage count, a disable) compares the bytes the record is stored in, so one stored with whitespace, or with a `<`, `>` or `&` not escaped, still matches it; a record with a field outside the condition that this build does not know is refused such a write, which would drop the field | no launch condition (a node-level key) |
| `MinTCB` | per class name, a map of TCB component name to minimum version | The result's class is a key of the map: every component it names is in the reported TCB and at or above its minimum. A component the result does not report fails | the reference values' floor applies alone |
| `MinRootClass` (`min_root_class`) | root class name: `hardware-rooted`, `platform-rooted` or `virtual`, strongest first | The result's root class is at or above it; a result that names no root class releases nothing | `platform-rooted`: never `virtual`, so a condition written before the field existed does not release to a virtual TPM |
| `VTPMBoundaries` (`vtpm_boundaries`) | list of distinct boundary names: `hypervisor`, `in-guest-svsm`, `in-guest-software`, `paravisor:<provider>` | A `virtual` result's boundary is one of these; a `hypervisor` result must also carry its host's result, verified and affirming, with an approved host class and a root class no lower than `MinRootClass` and never below `platform-rooted`; a list that repeats a boundary is refused at policy write | refused at policy write when `MinRootClass` is `virtual`; named only when it is |
| `MaxEvidenceAge` | duration (`max_evidence_age_seconds`) | Section 3: measured from the issue of the nonce the evidence binds, not from a time the evidence states. Age is taken once the nonce is consumed. A condition stored with an explicit `0`, which released nothing before zero meant the server's maximum, still releases nothing until the age is changed; it is written back with it while the age stays zero, so a guarded write of the stored record still matches it | the server's configured maximum (default 5 minutes, `DefaultMaxEvidenceAge`); a negative age is refused at policy write |

A condition stored with a field this build does not know, such as one a newer build wrote, still loads but releases nothing (`ErrNoReleasePolicy`): the field may be a restriction this build cannot check. Its usage counts (with the rotation schedule they move), disable, revocation and deletion are still written and keep the field; any other change, such as of `AllowedPrincipals` or `MaxUsageCount`, is refused until the owner writes a new condition without it.

The existing policy fields still apply: `AllowedPrincipals` and `DeniedPrincipals` are checked against the caller's mTLS identity, `ExpiresAt` and `MaxUsageCount` as for any use. A release counts as one use, stored with a guarded write of the record the decision read before the key leaves: a release whose record changed meanwhile (another release spent the last use) is refused with `ErrReleaseNotPermitted`. `ReleaseKey` is governed by a **new** operation name `release_key` in `AllowedOperations`; `export_key` stays unnameable. Until `release_key` is nameable in a policy record, a key whose `AllowedOperations` is not empty is refused at step 1.

## 6. Verbs

Served on every transport like the other `XKMSService` verbs, and re-exported by go-quicbaas. Both are **new**, and neither is served yet.

`ReleaseChallenge(ctx, ReleaseChallengeRequest) (ReleaseChallengeResponse, error)`

| Field | Direction | Meaning |
|---|---|---|
| `KeyID` | request | The key the caller will ask for; the challenge is bound to it and to the caller's identity |
| `Nonce` | response | 32 bytes |
| `ExpiresAt` | response | When the unused nonce lapses |
| `BindingHash` | response | The hash name for the binding digest of section 3; default `SHA-512` |
| `Suites` | response | The key-encapsulation suites the caller's policy allows, in the server's order of preference |

`ReleaseKey(ctx, ReleaseRequest) (ReleaseResponse, error)`

| Field | Direction | Meaning |
|---|---|---|
| `KeyID`, `KeyVersion` | request | The key; version 0 means current |
| `Nonce` | request | From `ReleaseChallenge` |
| `Evidence` | request | The envelope of section 2 |
| `Suites` | request | The caller's ordered offer of key-encapsulation suites; absent means the default (section 8: the hybrid suite; until `pq-kem-wrap` ships, the strongest allowed suite) |
| `RecipientPublicKey` | request | DER SubjectPublicKeyInfo, of the type the offered suites need |
| `Suite` | response | The suite chosen: the first offered name in the allowed set |
| `WrappedKey` | response | Section 8 |
| `KeyVersion` | response | The version released |
| `ResultID` | response | The attestation result the decision used |

The caller's tenant is its identity's tenant; no request field names a tenant.

**A node that asks for another tenant's unit.** A node can run units of several tenants (company ruling 2397), and some keys are needed before a unit starts and has an identity: the layer keys of an image and the key of a volume. The node asks for them under a delegation of the unit's tenant (go-qrdb `tenant-delegation`):

- The tenant's administrator writes a delegation policy that names the node's service principal, the permission of `ReleaseChallenge` and `ReleaseKey`, and the longest life. The node's go-qrdb issues a certificate inside that policy, and the node makes both calls with it. The identity's tenant is then the unit's tenant, so the key, its policy, the endorsements and the reference values are looked up there and nowhere else.
- The tenant's key policy names the node's principal in `AllowedPrincipals`, and the tenant's release condition judges the node's evidence. Both have to pass; the delegation alone releases nothing.
- Without a delegation the key is not found, as any key of another tenant. The answer says nothing of that tenant.
- Deleting the policy, revoking the certificate or disabling the principal ends it at the next call. The nonce of a challenge is bound to the delegated identity and to the key.
- The release record is written in the unit's tenant and names that tenant, the node's principal and the delegation.
- **A principal of another customer's tenant gets no key.** The way from one customer's tenant into another is go-qrdb's `cross-tenant-grants`, whose fixed set of actions that no grant can carry holds the export of key material. A node enrolled in one customer's tenant is therefore released no key of another customer's, whatever that tenant's key policy names.
- `CheckKeyRelease` follows the same rule.

The request and response messages carry no version of their own: they are versioned with the service's protobuf package. The release condition is versioned by the policy record's existing `Version` field, and the attestation result gains a format version field (**new**) so a stored result is read by later code.

## 7. The decision

In this order; the first failure ends the call with the error named in section 10, and writes a refusal record.

1. The caller is authenticated and its identity passes the key policy's principal lists and the `release_key` operation. The key is looked up in the identity's tenant, which for a delegated call is the tenant that delegated (section 6). The session of a cross-tenant grant is refused before the key is looked up.
2. The key has a release condition.
3. The nonce was issued to this caller for this key, is unused and unexpired. It is consumed now. The evidence is older than the condition's `MaxEvidenceAge` when the time since the nonce's issue exceeds it.
4. The envelope's format is a release-target class. Until the release-target flag lands (plan slice 4), every format registered in the `Registry` passes this step; a format registered there is trusted to be a release target.
5. The Verifier appraises the Evidence against the tenant's endorsements, collateral and the reference values the condition names. Every check must pass; an absent check is a failure. The Appraiser's launch-log check fails when the measurement log does not replay to the register values in the evidence or its own sequence or hash chain is broken (with or without a verified quote), and is absent when a launch register the Appraiser is configured with is not quoted or not recorded in the log; either is refused here with `ErrEvidenceRefused`, before steps 8 and 9.
6. The binding hash and a suite of the offer are in the allowed set, and the recipient key is of the type the chosen suite needs. Then the evidence binds the nonce, the algorithm parameters as the caller sent them and the recipient key (section 3).
7. The result's platform class is in `PlatformClasses`; its root class is at or above `MinRootClass`; for a `virtual` result, its boundary is in `VTPMBoundaries`; then its TCB meets `MinTCB`.
8. With `LaunchMeasurements`, the measurement log replays to the register values in the evidence and holds every digest in `LaunchMeasurements`. A condition without them checks nothing here; an absent log is then refused in step 9.
9. The log holds no policy-exception entry since boot. This is part of every release condition and no field of the condition turns it off. The absence of such entries counts only when the log replays to the register values in the evidence, starts at boot, and its format's entry in the format registry (`pkg/attestation/format`) declares a log that starts at boot and records policy exceptions; an absent log, a log that does not replay or start at boot, or a format not so declared is refused, never read as exception-free.
10. The result is stored with its identifier, the key is wrapped (section 8), and a release record is written.

A stored result is affirming for later relying-party decisions until the earliest of: the end of the tenant's freshness window (`freshness`, row `identity-standing`), counted from the time of the evidence, a newer result for the same node that is not affirming, or the revocation of the node's identity. A relying party that needs fresher state asks for new Evidence.

## 8. The wrapped key

The key is sealed to the recipient key with the chosen key-encapsulation suite (HPKE, RFC 9180, base mode). The suite is negotiated per the cryptographic agility contract; default: the hybrid `DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` (`DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` in a FIPS build; `pq-kem-wrap`). The pure `ML-KEM-768` and `ML-KEM-1024` suites and the classical `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` are offered where policy allows them. Until `pq-kem-wrap` ships, the build supports no hybrid suite, so the default is outside the allowed set and is replaced by the strongest allowed suite (crypto-agility section 4), today `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM`. `info` is `"xkms-key-release-info-v1" ‖ len(Suite) ‖ Suite ‖ len(ResultID) ‖ ResultID ‖ len(KeyID) ‖ KeyID`, each `len` the field's length as 16 bits big-endian, so no two releases share an info and the choice is authenticated by the decryption. Its label is its own, apart from the binding digest's `xkms-key-release-v1`. `WrappedKey` is the encapsulated key followed by the ciphertext. The caller opens it directly into a go-enclave handle of the best registered backend; the plaintext key never enters a heap buffer, a log line or an error value. A process on a confidential node for which go-enclave's `ConfinesProcess` is false does not call `ReleaseKey`.

## 9. The audit record

One record per call, release or refusal (**new**, appended to the audit log): a record format version (1), tenant, key identifier and version, the caller's SPIFFE ID, the delegation it acted under where there was one, the result identifier, the platform class, the verdict (`released`, the refusal error name, or `error` when the nonce store fails or a passed decision cannot be wrapped, in which case nothing is released), the reference-values name, and the time. No key material, nonce or evidence body is in it; the evidence is retrievable by the result identifier.

## 10. Errors

All **new**, typed, mapped on every transport. A refusal never says which reference value differed beyond the failing check's name. The error's name, as in this table, is the verdict of the refusal's audit record (section 9).

| Error | Returned when |
|---|---|
| `ErrReleaseNotPermitted` | Step 1: the principal or operation is not allowed |
| `ErrNoReleasePolicy` | Step 2: the key has no release condition |
| `ErrReleaseNonceInvalid` | Step 3: unknown, used, expired, or issued to another caller or key |
| `ErrEvidenceStale` | Step 3: more than `MaxEvidenceAge` has passed since the nonce was issued |
| `ErrReleaseClassUnsupported` | Step 4: the format is not registered in this build, or is not a release target (until plan slice 4, every registered format is a release target) |
| `ErrEvidenceRefused` (existing) | Step 5: a check failed or was absent, including a measurement log that does not replay to the register values in the evidence or omits a configured launch register, and a `hypervisor` vTPM result without an identified, affirming host result |
| `ErrCollateralUnavailable` (existing) | Step 5: vendor collateral is missing or expired |
| `ErrNoAllowedAlgorithm` (existing) | Step 6: no offered suite, or the binding hash, is in the allowed set, or the recipient key is not of the type the suite needs; a release refused for it is audited as `ErrNoAllowedAlgorithm` (the bound offer names no suite the release is wrapped with, or its binding hash is not computed) |
| `ErrEvidenceNotBound` | Step 6: the evidence does not bind the nonce or the recipient key |
| `ErrReleaseClassRefused` | Step 7: the platform class or TCB does not meet the condition; the result names no root class (`root-class-missing`), its root class is below `MinRootClass` (`root-class-below-minimum`), or its vTPM boundary is not in `VTPMBoundaries` (`vtpm-boundary-not-allowed`). For a `hypervisor` vTPM the host's result is judged too: a host root class that is missing (`root-class-missing`) or below `MinRootClass`, and never below `platform-rooted` (`root-class-below-minimum`), is refused here. A `hypervisor` vTPM whose host result is absent, not verified, or names a host class other than `none`, `sev-snp`, `tdx` or `arm-trustzone` is refused at step 5 with `ErrEvidenceRefused` |
| `ErrLaunchMeasurementAbsent` | Step 8: the condition has launch measurements and the log does not replay, or a required digest is not in it |
| `ErrPolicyExceptionPresent` | Step 9: the log holds a policy-exception entry since boot, or is absent, does not replay, does not start at boot, or is in a format not registered as recording policy exceptions |

## 11. What each caller sends

| Caller | Sequence |
|---|---|
| Node agent on a TPM node | `ReleaseChallenge`; create a TPM key and certify it with the AK; quote the launch register over the nonce; send `tpm-quote` with the event log, the node measurement log and the certification |
| Node agent in an SEV-SNP guest | `ReleaseChallenge`; generate the recipient key; request a report with the binding digest as report data; send `sev-snp-report` with the certificate table and the node measurement log (and the vTPM quote when the launch register is a vTPM) |
| Node agent in a TDX guest | `ReleaseChallenge`; generate the recipient key; request a quote with the binding digest as report data; send `tdx-quote` and the node measurement log |
| go-qrdb barrier key provider | The same sequence, made by the node's embedded go-xkms on the node's behalf, for the key reference the init statement names |
| `pkg/luks` provider (`luks-key-release`) | The same sequence inside the provider's passphrase call; the key identifier comes from the volume's LUKS2 token |
| ocicrypt key-provider unwrap (`image-key-wrap`) | The same sequence per image; the layer keys are unwrapped under the released image-key use, inside go-xkms |

## 12. What this does not do

- It does not make a per-tenant barrier protect a tenant from the node's operator: a barrier isolates tenants from each other. The operator is excluded only by a confidential node plus a release condition on the key.
- It does not seal locally. A key sealed to a TPM policy or to the SEV-SNP derived key opens only on the machine that sealed it and is a cache, never the only copy.
- It releases no Kubernetes cluster key: the cluster CA, token-signing and secrets-encryption keys are used in place.

## attested-key-release

The detail behind the `attested-key-release` row of [SPEC.md](../SPEC.md).

- Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: the key-encapsulation suite X25519 with ML-KEM-768 (HKDF-SHA-256, AES-256-GCM) (P-256 with ML-KEM-768 (HKDF-SHA-256, AES-256-GCM) in a FIPS build; `pq-kem-wrap`) and the binding hash `SHA-512`.
- The hardware classes are a registry of evidence formats, not a fixed list.
- A release condition may name a manifest policy (`manifest-policy`) that the caller's node layers must satisfy.
