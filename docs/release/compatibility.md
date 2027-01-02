# Public surfaces and compatibility

SPEC row: `public-surface-stability` (`docs/SPEC.md`), issue #3076.

This page lists every public surface go-xkms has today: its current version
and the file that defines it. It lists only surfaces the code has. A surface
the row names that the code does not yet have is listed under
[Not yet in the code](#not-yet-in-the-code).

Platform version: `0.70.0-alpha` (`VERSION`).

## Compatibility rule

- **Until the production release of version 1** (the freeze), any surface may
  change, in a release candidate too, with no compatibility or migration code.
- **From the freeze**, within a major version: no removal and no
  incompatible change, additive change only. A deprecated
  name keeps working until the next major version and through at least two
  minor releases after the one that deprecates it, and the release notes name
  its replacement. An upgrade from the previous
  release is tested in CI, per the stack's stability contract.
- **A security fix** breaks a surface within a major version only when no
  compatible fix exists. The project owner approves each case, and the release
  notes name the break, the reason and what to use instead. An approved break
  must be recorded in a list beside this page, with the surface, the exact
  change, the release, the reason, what to use instead and the reference of the
  approval. A guard accepts exactly that change, and writing a golden again
  accepts no break. An entry for a break not yet released fails the build if it
  matches no difference. The commit that prepares the release moves the entry to
  the released part of the list, where it stays for the rest of the major version.
  A guard that compares with a release uses the entries of later releases only,
  from both parts of the list. Adding an entry, changing any field of one, and
  removing a released one each need the project owner's approval. The
  list is slice 9 of [the row's plan](../plans/3076.md).
- **A draft standard** a surface follows may change. From the freeze the new form
  is then added beside the old one, and both are written and tested until the old
  one may go; before it the new form may take the old one's place.

## Surfaces

### Go API

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| `sdk/go` exported API (module `github.com/jeremyhahn/go-xkms/sdk/go`) | `0.70.0-alpha` (lockstep with the root module) | `sdk/go/go.mod`, `sdk/go/` | patch releases only: no added, removed or changed name (see [Go API guard](#go-api-guard)) |
| Root module `github.com/jeremyhahn/go-xkms` exported API (`pkg/`) | `0.70.0-alpha` | `go.mod`, `pkg/` | patch releases only: no added, removed or changed name (see [Go API guard](#go-api-guard)) |

These are the only two Go modules (`go.mod`, `sdk/go/go.mod`).

#### Go API guard

What `scripts/release-alpha.sh` enforces today is a **patch check**: when the
release is a patch bump and the current tag exists, it builds
`scripts/exportsurface`, compares the exported Go API of both modules at that
tag with the release tree, and refuses the release if any exported name was

- **added** (`+` lines),
- **removed** (`-` lines), or
- **changed** (`~` lines, with the old and the new form).

`exportsurface` records each exported name with its declaration, struct fields
and interface methods among them. A changed function signature, field type,
interface method, type parameter, variable type or constant value is a change;
a renamed parameter, a comment, formatting or a move within the package is
not.

What the check does not see:

- a minor or major bump, or a release with no baseline tag, skips the
  comparison entirely. Until the freeze a minor release may change any
  surface;
- `exportsurface` reads source and resolves no types. It cannot see a type
  inferred from a function call, a constant's value taken from another package,
  or a change inside an unexported type that an exported name leads to. The
  full list is in
  [What a source reader cannot see](../release-engineering/engineering.md#what-a-source-reader-cannot-see).

**Gap:** no Go API guard covers a minor release yet. From the freeze, the row's
"no removal and no incompatible change within a major version" needs a check
that refuses a removed or changed name on every non-major bump.

### Wire APIs

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| gRPC services, package `xkms.v1` (`KeystoreService` and the other services in the file) | `v1` | `pkg/api/grpc/proto/xkmsv1/xkms.proto` | protobuf breaking-change check `internal/publicsurface/proto_surface_test.go` against `internal/publicsurface/testdata/proto-xkms.v1.golden` |
| gRPC service `trustedca.admin.v1.AdminService` | `v1` | `api/proto/admin.proto` | same check, `internal/publicsurface/testdata/proto-trustedca.admin.v1.golden` |
| REST routes | path-versioned: `/api/v1/...` (the key, certificate, tenant and admin API), `/xkms/v1/ssh/...` (the XKMS SSH routes, among them `/xkms/v1/ssh/keys`), `/v1/ca/bootstrap`; unversioned: the health probes `/health`, `/health/live`, `/health/ready`, `/health/startup`, and, when the web UI is enabled, the embedded single-page UI under its path prefix (`UIOptions.PathPrefix`, default `/ui/`) and, with `UIOptions.RedirectRoot`, a `GET /` redirect to it | `pkg/api/rest/` (route registration: `Routes()`, and the web UI mount in `pkg/api/rest/server.go` through `pkg/webui`) | REST route golden `pkg/api/rest/route_surface_golden_test.go`, `pkg/api/rest/testdata/rest-routes.golden`, beside the authorization goldens `pkg/api/rest/authz_golden_test.go`; the web UI routes are mounted outside `Routes()`: web UI route golden `pkg/api/rest/webui_route_golden_test.go`, `pkg/api/rest/testdata/webui-routes.golden` (the routes a server with the UI enabled at the default prefix and `RedirectRoot` set serves beyond one with the UI off) |
| Routes `xkmsd` mounts beside the REST API (`cmd/xkmsd`): the ACME server under its directory path (`acme.directory_path`, default `/acme`: `/acme/directory`, `/acme/new-nonce`, `/acme/new-account`, `/acme/new-order`, ...); unversioned: the ACME admin plane `/admin/...` (`pkg/acme/admin` `Routes`, among them `/admin/status`, `/admin/certificates`, `/admin/accounts`, `/admin/audit`) and the admin web UI under `/admin-ui`; path-versioned: the admin module's tenant routes `/api/v1/tenants/{id}/...` (users, roles, EAB keys, intermediate CAs, root CA, device configurations, endorsements, tenant status) and the cluster CA secret delivery `/api/v1/cluster/secret` | ACME paths per RFC 8555; the admin plane by the ACME admin API version below; the rest the platform version | `cmd/xkmsd/acme.go` (ACME router, `SecretDeliveryPath`), `cmd/xkmsd/admin.go` (`adminUIPrefix`, the admin plane) | not in the REST route golden: xkmsd route golden `cmd/xkmsd/route_surface_golden_test.go`, `cmd/xkmsd/testdata/xkmsd-routes.golden` (every ACME route at the default directory path, the secret delivery, and every admin module route with the permission the listener demands); the ACME admin API document by the OpenAPI check below; `internal/publicsurface/compatibility_doc_test.go` (`TestCompatibilityDoc_XkmsdMountedRoutes`) holds this row to the mounts in `cmd/xkmsd` |
| ACME admin OpenAPI document | API version `1.0.0` (`info.version` of `admin-api.yaml`), OpenAPI 3.1.0 | `pkg/acme/api/swagger/openapi/admin-api.yaml` | `pkg/acme/api/server/openapi_admin_spec_test.go` |

### Stored formats

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Key blob: a data-encryption key wrapped by the xkms key-wrap provider, JSON envelope `{f, v, n, t, m, c}`, AAD `go-xkms/keywrap/v1:<keyRef>` | format `1` (`keyWrapFormat`) | `pkg/xkms/keywrap.go` (`keyWrapEnvelope`, `Wrap`, `Unwrap`) | goldens in `pkg/xkms/testdata/stored-format/`, test `pkg/xkms/keywrap_golden_test.go`: `key-blob-v1-software.json`, a blob the software backend wrote under a fixed test wrapping key, unwrapped byte for byte through the real software backend; `key-blob-v1.json`, the deterministic envelope `Wrap` writes |
| Sealed blob: `types.SealedData` JSON (`backend`, `ciphertext`, `nonce`, ...), as the secret sealer writes it under the HKDF info `go-xkms/seal/secret-sealer/v1`; the sealed-blob store keeps these bytes in `sealblobstore.Entity.SealedData` | `v1` (HKDF info) | `pkg/types/types.go` (`SealedData`), `pkg/seal/secret_sealer.go`, `pkg/sealblobstore/entity.go` | golden `pkg/seal/testdata/stored-format/sealed-blob-secret-sealer-v1.json`, test `pkg/seal/secret_sealer_golden_test.go` (software sealer, unsealed); the fields the hardware sealers write (`tpm_public`, `tpm_private`, `key_id`, `metadata` of the TPM2 sealer; `nonce`, `tag`, `key_id`, `metadata` of PKCS#11; `key_id`, `metadata` of AWS KMS) by the sealed-root-key goldens below |
| Audit record: `audit.Event` mapped onto go-qrdb's `NodeAuditEvent`, stored by the durable file logger (`NewAuditFileLogger`) as SHA-256 hash-chained NDJSON (`prev_hash` from the second record) | `v1` (fixture), record type and chain from the pinned go-qrdb `sdk/go` | `pkg/audit/emit.go` (`Event`, `Emit`, `toNodeEvent`); the file logger in go-qrdb | test `pkg/audit/record_golden_test.go`: golden trail `pkg/audit/testdata/stored-format/audit-trail-v1.ndjson` reopened by the file logger, chain verified, events read back through its `Query`, then appended to; golden record `audit-record-v1.json` for the mapped event |
| Sealed root key: `seal.SealedRootKey` (JSON `strategy`, `version`, `hardware_payload`, `created_at`, ...) the TPM2, PKCS#11 and cloud KMS seal strategies persist; `hardware_payload` is the backend's `types.SealedData` JSON | version `1` (`sealedRootKeyVersion`); the type from the pinned go-qrdb `sdk/go` | `pkg/seal/strategy.go`, readers `UnsealRootKey` in `pkg/seal/strategy_tpm2.go`, `strategy_pkcs11.go`, `strategy_cloud.go` | goldens `pkg/seal/testdata/stored-format/sealed-root-key-{tpm2,pkcs11,awskms}-v1.json`, test `pkg/seal/sealed_root_key_golden_test.go`: each written by the named backend's sealer (the TPM2 simulator, a SoftHSM PKCS#11 token, the AWS KMS sealer over a stub KMS client), its payload fields and metadata keys matched exactly, opened by its strategy's `UnsealRootKey`, and refused when a backend field is renamed; the PKCS#11 and AWS KMS goldens run under the `pkcs11` and `awskms` build tags |
| Enclave provider envelope `XKEP`: the binary envelope (magic `XKEP`, version byte, purpose byte `1` protected key / `2` sealed root, the backend's `types.SealedData` fields length-prefixed, key version, metadata, HMAC-SHA256 tag) that `enclaveprovider.KeyProtector.Protect` and `ProvisionRoot` return | version `1` (`envelopeVersion`) | `pkg/enclaveprovider/envelope.go` (`encodeEnvelope`, reader `decodeEnvelope`), readers `KeyProtector.Unprotect` and `RootUnsealer.UnsealRoot` in `pkg/enclaveprovider/provider.go` | goldens `pkg/enclaveprovider/testdata/envelope-golden/protected-key.hex` and `sealed-root.hex`, test `pkg/enclaveprovider/envelope_golden_test.go`: each read (decode, tag verified, every field recovered) and re-written byte for byte. Gap: the goldens are sealed by a test sealer, so no backend's own sealed payload inside an envelope is pinned |
| TPM enclave key blob: the blob the TPM enclave provider's `Protect` returns (version byte, then the sealed object's TPM2B_PUBLIC and TPM2B_PRIVATE areas, each with a 16-bit length) | version `1` (`tpmBlobVersion`) | `pkg/enclaveprovider/tpm/blob.go` (`encodeBlob`, reader `parseBlob`) | `pkg/enclaveprovider/tpm/blob_test.go`: `TestBlob_RoundTrip` (version byte and layout), `TestBlob_Refused` (version `2` refused); golden `pkg/enclaveprovider/tpm/testdata/blob-golden/key-blob-v1.hex`, test `pkg/enclaveprovider/tpm/blob_golden_test.go` (read by `parseBlob`, the public area held to the sealed-object template, re-framed byte for byte, altered framing refused). Gap: the golden's private area is not one a TPM sealed, so no device unseal of a committed blob is pinned |
| Confidential-VM enclave key blob: the blob the AMD SEV-SNP confidential-VM provider's `Protect` returns (version byte and the `MSG_KEY_REQ` key request as AES-GCM additional data, then nonce, ciphertext and tag) | version `1` (`blobVersion`) | `pkg/enclaveprovider/confidentialvm/keyprotector.go` (`sealBlob`, reader `blobRequest`) | `pkg/enclaveprovider/confidentialvm/keyprotector_test.go`: `TestBlob_RoundTripsAndRefusesEveryAlteredByte` (version byte and layout), `TestBlobRequest_RefusesABlobThisGuestDidNotMake` (version `2` refused); golden `pkg/enclaveprovider/confidentialvm/testdata/blob-golden/key-blob-v1.hex`, test `pkg/enclaveprovider/confidentialvm/blob_golden_test.go` (sealed by `sealBlob` under a fixed derived key: its key request read by `blobRequest`, opened by `openBlob`, the header `sealBlob` writes matched byte for byte; the nonce is random, so the rest is not) |
| vTPM generation record: JSON (`id`, `format_version`, `key`, `generation`) under the key `{tenant}/vtpm-generations/shared/{host EK digest, hex}/{VM ID}`, entity type `vtpm_generations` | format version `1` (`generationFormatVersion`; any other version is refused) | `pkg/attestation/vtpmappraisal/generations.go` (`generationEntity`, `generationKey`, reader `GenerationRecords.Generation`) | golden `pkg/attestation/vtpmappraisal/testdata/stored-format/vtpm-generation-v1.json`, test `pkg/attestation/vtpmappraisal/generations_test.go` (`TestGenerations_StoredFormGolden`: written byte for byte, read back, and refused with another format version, with none, or with no generation) |
| OP-TEE sealed blob (COSE_Encrypt0, version header `1`) | `1` | SPEC row `optee-sealed-blob`, `docs/optee-sealed-blob/` | that row's tests |

### Attestation formats

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| TPM event log | the TCG PC Client Platform Firmware Profile crypto-agile format: the first record is the `EV_NO_ACTION` header carrying the `Spec ID Event03` TCG_EfiSpecIDEvent, which declares the digest algorithms and sizes; its spec version (`SpecVersionMajor`, `SpecVersionMinor`, `SpecErrata`) is recorded, not enforced; a log without that header (the SHA-1-only legacy format) is refused | `pkg/attestation/evidence/eventlog.go` (`ParseEventLog`, `SpecID`, `specIDSignature`) | `pkg/attestation/evidence/eventlog_test.go`; the captured event log `test/integration/tpm2/testdata/real_eventlog.bin` is read by `TestIntegration_RealEventLog` (`test/integration/tpm2/eventlog_pcr_test.go`) |
| Evidence, other technologies (TPM quote, peer, host and container appraisal) | platform version (no format version of their own) | `pkg/attestation/invariants.go` (`Evidence`), `pkg/attestation/evidence/` (quote, AK and EK certificates), `pkg/attestation/peer/types.go`, `pkg/attestation/appraisal/host.go`, `pkg/attestation/appraisal/container.go` | no golden; the software-generated virtual TPM recording `test/integration/virtual-tpm-appraisal/testdata/recorded.json` by `test/integration/virtual-tpm-appraisal/virtual_tpm_appraisal_test.go` (see [Not yet in the code](#not-yet-in-the-code)) |
| DICE alias claims set | claims set versions `1` and `2` (`ProfileVersion1`, `ProfileVersion2`; version 2 carries `eat_profile` and submodules), and the trusted-firmware EAT profile (`ProfileTrustedFirmware`) | `pkg/attestation/dice/eat_profile.go`, `pkg/attestation/dice/claims_v2.go`, `pkg/attestation/dice/verify.go` | `pkg/attestation/dice/eat_profile_test.go` (each version told from its claims set); sets are built by the test fixture, no captured claims set is committed |
| AMD SEV-SNP attestation report | report versions `2` and `3` (version 3 adds the CPUID fields; any other version is refused) | `pkg/attestation/vmevidence/snp.go` (`verifySNP`) | `pkg/attestation/vmevidence/snp_test.go`: `TestVerifySNP_AcceptsTheReportVersionsItReads` (2 and 3 accepted), `TestVerifySNP_RefusesMalformedReports` (1 and 4 refused); reports are built by the test fixture, no captured report is committed |
| Intel TDX quote | quote version `4` (`tdxVersion`; any other version is refused) | `pkg/attestation/vmevidence/tdx.go` (`verifyTDX`, `parseTDXQuote`) | `pkg/attestation/vmevidence/tdx_test.go`: `TestVerifyTDX_AcceptsAQuoteChainedToAStoredRoot` (4 accepted), `TestVerifyTDX_RefusesMalformedQuotes` (3 and 5 refused); quotes are built by the test fixture, no captured quote is committed |
| Arm CCA attestation token | platform profile `tag:arm.com,2023:cca_platform#1.0.0` with realm profile `tag:arm.com,2023:realm#1.0.0` (`ProfilePlatform`, `ProfileRealm`; the pair is required, any other profile is refused); the RMM 1.0 beta platform profile `http://arm.com/CCA-SSD/1.0.0` with no realm profile only when `AllowLegacyProfile` is set | `pkg/attestation/cca/cca.go` | `pkg/attestation/cca/cca_test.go` (`TestVerifyRefusesMismatchedProfiles`); captured TF-RMM token `pkg/attestation/cca/testdata/tf-rmm-cca-token.cbor` (with `tf-rmm-cpak.pub`), which carries the legacy profile and is read with `AllowLegacyProfile` (`pkg/attestation/cca/cca_recorded_test.go`, `TestVerifyRefusesLegacyProfileByDefault`) |
| NVIDIA GPU attestation report | SPDM version `1.1` (`spdmVersion11`; any other SPDM version is refused) | `pkg/attestation/gpu/gpu.go`, `pkg/attestation/gpu/verify.go` | `pkg/attestation/gpu/gpu_test.go` (`TestVerifyRefusesMalformedReport`: SPDM 1.2 refused); captured H100 report `pkg/attestation/gpu/testdata/nvidia-h100-report.hex` (with `nvidia-h100-chain.pem`, `nvidia-device-root.pem`) |
| Attestation result | result format version `1` (`ResultFormatVersion`, written to every stored appraisal result, `appraisal.AttestationResult`, as `format_version`); `xkms.v1.AttestationResult` on the wire; the signed per-layer results are compact JWS of type `ar+jwt` and carry no `format_version` | `pkg/attestation/appraisal/verifier.go` (`AttestationResult`, `ResultFormatVersion`), its store `pkg/attestation/appraisal/results.go` (`Keep`, `Get`, `Record`, `Latest`, `ResultRecord`), `pkg/attestation/results/result.go` (`Result`, `Basis`), `pkg/api/grpc/proto/xkmsv1/xkms.proto` | stored appraisal result: goldens `pkg/attestation/appraisal/testdata/stored-format/appraisal-result-v1.json` (as `Results.Keep` writes it) and `appraisal-result-record-v1.json` (as `Results.Record` writes it), test `pkg/attestation/appraisal/stored_result_golden_test.go` (written byte for byte, read back by `Get` and `Latest` with every field); signed layer results: golden `pkg/attestation/results/testdata/wire-format/attestation-result-v1.json` (payload and signed `ar+jwt` token per layer, no stored appraisal), test `pkg/attestation/results/result_golden_test.go`; protobuf check for the carrying field only (see below) |
| Android key attestation (certificate chain with the KeyDescription extension) | the attestation and KeyMint versions the chain's KeyDescription carries (`AttestationVersion`, `KeymasterVersion`); the reader records them and refuses none | `pkg/attestation/android/extension.go` (`ParseKeyAttestation`, `VerifyKeyAttestation`), `pkg/attestation/android/device.go` | captured chains `pkg/attestation/android/testdata/android_emulator_chain.txt` (`TestParseKeyAttestation_RealEmulatorChain`, `pkg/attestation/android/extension_realchain_test.go`) and `pkg/attestation/android/testdata/android_sm_s918u_chain.txt` from a Galaxy S23 Ultra (`TestVerifyAndroidDeviceKey_RealHandsetSatisfiesTheHardwarePolicy`, `pkg/attestation/android_device_test.go`) |
| Reference values (CoRIM / CoSWID manifests) | platform version; `xkms.v1.AttestationReferenceValues` on the wire | `pkg/attestation/refvalue/refvalue.go` (`Manifest`, `ReferenceValue`), `pkg/attestation/appraisal/verifier.go` (`ReferenceValues`), `pkg/api/grpc/proto/xkmsv1/xkms.proto` | golden signed CoRIM `pkg/attestation/refvalue/testdata/wire-format/reference-values-v1.cbor`, test `pkg/attestation/refvalue/refvalue_golden_test.go`; protobuf check for the carrying field only (see below) |

The protobuf breaking-change check and the payload goldens guard different
things:

- **Protobuf check** (`internal/publicsurface/proto_surface_test.go`): the
  message and field shape only. `AttestationResult.results` is a
  `repeated string` and `signed_corim` is `bytes`; the check sees those
  field numbers and types, never the signed payload inside them. A claim
  renamed inside the result token or a changed CoRIM map passes it.
- **Payload goldens**: the signed payloads themselves. The compact JWS
  `ar+jwt` result tokens and their claims are pinned by
  `attestation-result-v1.json` (`TestResultGolden_VerifiesTheGoldenTokens`);
  the COSE_Sign1 signed CoRIM, its headers and corim-meta by
  `reference-values-v1.cbor` (`TestRefValueGolden_VerifiesTheGoldenCoRIM`).
- **Evidence**: the committed evidence payloads are the captured CCA token
  and GPU report, the captured Android key attestation chains
  `pkg/attestation/android/testdata/android_emulator_chain.txt` and
  `pkg/attestation/android/testdata/android_sm_s918u_chain.txt`, the
  captured TPM event log
  `test/integration/tpm2/testdata/real_eventlog.bin` and the
  software-generated virtual TPM recording
  `test/integration/virtual-tpm-appraisal/testdata/recorded.json`; see the
  evidence rows above.

### Certificate profiles

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Built-in certificate profiles (server, client, email, OCSP responder, timestamping, CA, ACME leaf, code signing, DICE IDevID, FIDO2 attestation, IPsec VTEP, X.509-SVID, TCG EK / AK / IAK / IDevID / LAK) | platform version | `pkg/ca/profiles.go` (`NewDefaultProfileRegistry`), `pkg/ca/profile_*.go` | golden certificate per profile `pkg/ca/profile_golden_test.go`, `pkg/ca/testdata/profile-golden/` |

### Algorithm identifiers

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| `crypto-agility` algorithm identifiers, their registry code points (JOSE, COSE, X.509, TLS, TPM, LUKS2), and the composed suite (`<KEM>/<KDF>/<AEAD>`) and hybrid signature (`<classical>+<ML-DSA>`) names | platform version | canonical table: [section 1 of the crypto-agility contract](../crypto-agility/engineering.md#1-identifiers); code: `pkg/cryptoagility/names.go`, `pkg/cryptoagility/registry.go`, `pkg/cryptoagility/suite.go` | golden `pkg/cryptoagility/testdata/algorithm-identifiers.golden` (every identifier and code point; representative suite and hybrid names, among them the key-release suite, parsed and re-encoded), test `pkg/cryptoagility/identifiers_golden_test.go`; names: `pkg/cryptoagility/names_test.go` (`TestNames_ExactMatch`, `TestClasses`, `TestFIPS_OutsideModule`) and `pkg/cryptoagility/names_doc_test.go` (`TestNames_MatchTheCanonicalTable`: the names of every kind equal the canonical table); registry code points: `pkg/cryptoagility/registry_test.go` (`TestRegistryMap_RoundTrip`, `TestRegistryMap_KnownValues`, `TestRegistryMap_UnknownRefused`) |

### Kubernetes plugins

Built with the `kubernetes` build tag, as separate binaries. The API server
stores the `key_id` and the ciphertext in etcd beside each data key, so both
are stored formats.

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Kubernetes KMS plugin `xkms-kubernetes-kms`: the upstream KMS gRPC service (`k8s.io/kms/apis/v2`) on a Unix socket | upstream KMS API `v2` (`APIVersion`, the version `Status` reports) | `cmd/xkms-kubernetes-kms`, `pkg/kubernetes/kmsplugin/service.go` | `pkg/kubernetes/kmsplugin/service_test.go`, `cmd/xkms-kubernetes-kms/main_test.go`; `internal/publicsurface/compatibility_doc_test.go` (`TestCompatibilityDoc_KubernetesKMSPlugin`) holds the rows of this table to the constants |
| KMS plugin `key_id`: `<key>/<version>`, a go-xkms key name (1 to 255 ASCII letters, digits, `_`, `.`, `-`) and its version in canonical decimal from 1; any other form is refused | no version number of its own | `pkg/kubernetes/kmsplugin/keyid.go` (`keyID`, reader `parseKeyID`) | `pkg/kubernetes/kmsplugin/keyid_test.go`; the `key_id` `golden-kek/1` of the ciphertext goldens below |
| KMS plugin ciphertext: format byte, nonce mode byte (`0` explicit, `1` random, the FIPS-only mode), nonce length byte, nonce, tag length byte, tag, sealed bytes; under 1024 bytes; sealed with the additional data `go-xkms kubernetes-kms-plugin\x00`, format byte, nonce mode byte, key name | format `1` (`formatV1`), label `additionalDataLabel` | `pkg/kubernetes/kmsplugin/sealed.go` (`sealed.marshal`, reader `parseSealed`, `additionalData`) | goldens `pkg/kubernetes/kmsplugin/testdata/stored-format/kms-ciphertext-v1.hex` and `kms-ciphertext-v1-fips.hex` (written under `fips140=only`), test `pkg/kubernetes/kmsplugin/sealed_golden_test.go`: each sealed by the software backend under a fixed test key, opened by the plugin's `Decrypt`, re-framed byte for byte, and refused with a changed format byte, nonce mode or key name; `pkg/kubernetes/kmsplugin/sealed_test.go` |

## Not yet in the code

- **Other Kubernetes-facing plugins** (such as the token signer, whose
  service package is on `main` without a binary; they track upstream
  Kubernetes interface versions): the KMS plugin
  [above](#kubernetes-plugins) is the only one with a binary on `main`. When
  another lands, add it there with the upstream interface version it
  implements.
- **Evidence envelope**: there is no single versioned envelope type; the
  evidence types above are per technology. The row's envelope gets its entry
  when it exists.
- **Golden fixture for the evidence formats**: there is no single evidence
  format to pin (see the envelope above). The CCA token, the GPU report,
  the Android key attestation chains and the TPM event log have captured
  samples; the SEV-SNP, TDX and DICE rows are
  guarded by fixture-built evidence only, and the other technologies have no
  golden yet.
