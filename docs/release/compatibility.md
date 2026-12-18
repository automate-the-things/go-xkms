# Public surfaces and compatibility

SPEC row: `public-surface-stability` (`docs/SPEC.md`), issue #3076.

This page lists every public surface go-xkms has today: its current version
and the file that defines it. It lists only surfaces the code has. A surface
the row names that the code does not yet have is listed under
[Not yet in the code](#not-yet-in-the-code).

Platform version: `0.67.0-alpha` (`VERSION`).

## Compatibility rule

- **Until the version 1 release-candidate freeze**, any surface may change,
  with no compatibility or migration code.
- **From the freeze**, within a major version: no removal and no
  incompatible change, additive change only. A deprecation is stated in the
  release notes with its deprecation period, and an upgrade from the previous
  release is tested in CI, per the stack's stability contract.

## Surfaces

### Go API

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| `sdk/go` exported API (module `github.com/jeremyhahn/go-xkms/sdk/go`) | `0.67.0-alpha` (lockstep with the root module) | `sdk/go/go.mod`, `sdk/go/` | exported-API diff `scripts/exportsurface` (run at release) |
| Root module `github.com/jeremyhahn/go-xkms` exported API (`pkg/`) | `0.67.0-alpha` | `go.mod`, `pkg/` | exported-API diff `scripts/exportsurface` (run at release) |

These are the only two Go modules (`go.mod`, `sdk/go/go.mod`).

### Wire APIs

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| gRPC services, package `xkms.v1` (`KeystoreService` and the other services in the file) | `v1` | `pkg/api/grpc/proto/xkmsv1/xkms.proto` | protobuf breaking-change check `internal/publicsurface/proto_surface_test.go` against `internal/publicsurface/testdata/proto-xkms.v1.golden` |
| gRPC service `trustedca.admin.v1.AdminService` | `v1` | `api/proto/admin.proto` | same check, `internal/publicsurface/testdata/proto-trustedca.admin.v1.golden` |
| REST routes | unversioned paths, platform version | `pkg/api/rest/` (route registration) | REST route golden `pkg/api/rest/route_surface_golden_test.go`, `pkg/api/rest/testdata/rest-routes.golden`, beside the authorization goldens `pkg/api/rest/authz_golden_test.go` |
| ACME admin routes on the xkmsd unified listener | unversioned paths, platform version | `pkg/acme/admin/routes.go` (`Routes`), mounted by `cmd/xkmsd/admin.go` (`adminRoutes`, `adminUIPrefix`); prefixes below | prefix check `cmd/xkmsd/admin_route_inventory_test.go` against `admin.Routes()` and `adminUIPrefix`, beside `cmd/xkmsd/admin_authz_test.go` |
| ACME admin OpenAPI document | platform version | `pkg/acme/api/swagger/openapi` | `pkg/acme/api/server/openapi_admin_spec_test.go` |

#### Admin route prefixes on the unified listener

xkmsd mounts the ACME admin route table and the admin SPA on its unified
listener beside the REST routes above. The standalone REST golden does not
cover them. Every route of `admin.Routes()` lies under one of these
prefixes, and each prefix carries at least one route or the SPA:

| Prefix | What is mounted |
|---|---|
| `/admin` | ACME admin API: certificates, accounts, orders, audit, status, stats, algorithms |
| `/api/v1/tenants` | ACME admin tenant API: tenant record updates, tenant CA hierarchy, external account bindings, endorsement approvals |
| `/admin-ui` | admin SPA (static assets) |

### Stored formats

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Key blob: a data-encryption key wrapped by the xkms key-wrap provider, JSON envelope `{f, v, n, t, m, c}`, AAD `go-xkms/keywrap/v1:<keyRef>` | format `1` (`keyWrapFormat`) | `pkg/xkms/keywrap.go` (`keyWrapEnvelope`, `Wrap`, `Unwrap`) | golden `pkg/xkms/testdata/stored-format/key-blob-v1.json`, test `pkg/xkms/keywrap_golden_test.go` |
| Sealed blob: `types.SealedData` JSON (`backend`, `ciphertext`, `nonce`, ...), as the secret sealer writes it under the HKDF info `go-xkms/seal/secret-sealer/v1`; the sealed-blob store keeps these bytes in `sealblobstore.Entity.SealedData` | `v1` (HKDF info) | `pkg/types/types.go` (`SealedData`), `pkg/seal/secret_sealer.go`, `pkg/sealblobstore/entity.go` | golden `pkg/seal/testdata/stored-format/sealed-blob-secret-sealer-v1.json`, test `pkg/seal/secret_sealer_golden_test.go` |
| Audit record: `audit.Event` mapped onto go-qrdb's `NodeAuditEvent` (JSON) | `v1` (fixture), record type from the pinned go-qrdb `sdk/go` | `pkg/audit/emit.go` (`Event`, `Emit`, `toNodeEvent`) | golden `pkg/audit/testdata/stored-format/audit-record-v1.json`, test `pkg/audit/record_golden_test.go` |
| Stored appraisal: `appraisal.AttestationResult` JSON as `Results.Keep` writes it and `Results.Get` reads it (under `<tenant>/result-id/<id>`; `Results.Record` keeps the latest per attestation key inside `ResultRecord`) | format `1` (`ResultFormatVersion`, field `format_version`) | `pkg/attestation/appraisal/verifier.go` (`AttestationResult`, `ResultFormatVersion`), `pkg/attestation/appraisal/results.go` (`Keep`, `Get`, `Record`, `Latest`) | golden `pkg/attestation/appraisal/testdata/stored-format/attestation-appraisal-v1.json` written by `Keep` and read back through `Get`, test `pkg/attestation/appraisal/stored_result_golden_test.go` |
| OP-TEE sealed blob (COSE_Encrypt0, version header `1`) | `1` | SPEC row `optee-sealed-blob`, `docs/optee-sealed-blob/` | that row's tests |

### Attestation formats

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Evidence (the per-technology evidence go-xkms accepts) | platform version | `pkg/attestation/invariants.go` (`Evidence`), `pkg/attestation/evidence/` (quote, event log, AK and EK certificates), `pkg/attestation/cca/cca.go`, `pkg/attestation/dice/verify.go`, `pkg/attestation/gpu/gpu.go`, `pkg/attestation/peer/types.go`, `pkg/attestation/appraisal/host.go`, `pkg/attestation/appraisal/container.go` | none yet (see [Not yet in the code](#not-yet-in-the-code)) |
| Signed attestation result: the per-layer `results.Result` payload of each `ar+jwt` JWS (no `format_version` field) | platform version; `xkms.v1.AttestationResult` on the wire | `pkg/attestation/results/result.go` (`Result`, `Basis`), `pkg/api/grpc/proto/xkmsv1/xkms.proto` | golden `pkg/attestation/results/testdata/wire-format/attestation-result-v1.json` (payload and signed `ar+jwt` token per layer), test `pkg/attestation/results/result_golden_test.go`; protobuf check |
| Reference values (CoRIM / CoSWID manifests) | platform version; `xkms.v1.AttestationReferenceValues` on the wire | `pkg/attestation/refvalue/refvalue.go` (`Manifest`, `ReferenceValue`), `pkg/attestation/appraisal/verifier.go` (`ReferenceValues`), `pkg/api/grpc/proto/xkmsv1/xkms.proto` | golden signed CoRIM `pkg/attestation/refvalue/testdata/wire-format/reference-values-v1.cbor`, test `pkg/attestation/refvalue/refvalue_golden_test.go`; protobuf check |

The wire forms of the result and the reference values are also covered by
the protobuf breaking-change check. Neither check covers the stored
appraisal: it is its own format, listed under [Stored formats](#stored-formats).

The TPM event log (`pkg/attestation/evidence/eventlog.go`, `ParseEventLog`)
is the TCG PC Client crypto-agile log, and its format version is in the log
itself, not the platform version. The reader requires the header record: an
`EV_NO_ACTION` event on PCR 0 whose data starts with the `Spec ID Event03`
signature, declaring 1 to `MaxAlgorithms` digest algorithms, each once and
with the digest size the algorithm produces. It records the header's
`SpecVersionMajor`, `SpecVersionMinor`, `SpecErrata`, `PlatformClass` and
`UintnSize` in `SpecID` and does not enforce their values: a log is accepted
or refused by the signature and the algorithm table, not by the version
numbers. The test logs (`pkg/attestation/evidence/eventlog_test.go`) carry
spec version major 2.

### Certificate profiles

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| Built-in certificate profiles (server, client, email, OCSP responder, timestamping, CA, ACME leaf, code signing, DICE IDevID, FIDO2 attestation, IPsec VTEP, X.509-SVID, TCG EK / AK / IAK / IDevID / LAK) | platform version | `pkg/ca/profiles.go` (`NewDefaultProfileRegistry`), `pkg/ca/profile_*.go` | golden certificate per profile `pkg/ca/profile_golden_test.go`, `pkg/ca/testdata/profile-golden/` |

### Algorithm identifiers

| Surface | Version | Defined in | Guard |
|---|---|---|---|
| `crypto-agility` algorithm identifiers, their registry code points (JOSE, COSE, X.509, TLS, TPM, LUKS2), and the composed suite (`<KEM>/<KDF>/<AEAD>`) and hybrid signature (`<classical>+<ML-DSA>`) names | platform version | `pkg/cryptoagility/names.go`, `pkg/cryptoagility/registry.go`, `pkg/cryptoagility/suite.go` | golden `pkg/cryptoagility/testdata/algorithm-identifiers.golden` (every identifier and code point; representative suite and hybrid names, among them the key-release suite, parsed and re-encoded), test `pkg/cryptoagility/identifiers_golden_test.go` |

## Not yet in the code

- **Kubernetes-facing plugins** (the KMS plugin and the other plugins of the
  `kubernetes-pki` row, which track upstream Kubernetes interface versions):
  no plugin is on `main` yet. When one lands, add it here with the upstream
  interface version it implements.
- **Evidence envelope**: there is no single versioned envelope type; the
  evidence types above are per technology. The row's envelope gets its entry
  when it exists.
- **Golden fixture for the evidence formats**: there is no single evidence
  format to pin (see the envelope above); the per-technology evidence has no
  golden yet.
