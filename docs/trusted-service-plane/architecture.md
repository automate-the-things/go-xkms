# Trusted service plane

> **Status: DESIGN** · Approved with corrections
> go-xkms's part of the trusted service plane: rows, seams, moves and order. The SPEC rows it names are normative once they land in [SPEC.md](../SPEC.md).

Design page. Approved with corrections; this version carries the corrections.
"gtp" is go-trusted-platform.

## Rows

| Row | Status | Blocked on |
|---|---|---|
| `attested-caller-gate` | shipped | nothing |
| `trust-roots` | shipped | nothing |
| `image-signing` | in progress | nothing |
| `workload-identity` | in progress | nothing |
| `transparency-log` | in progress | nothing |
| `hsm-self-defence` | future | `hsm-device-protocol` (#1573), the HSM node |

## 1. Attested-caller gate (`attested-caller-gate`)

- The gate already exists:
  - `pkg/attestation/peergate` implements go-qrdb's `auth.PeerAttestationVerifier` (`verifier.go:196` VerifyPeer, `collector.go:115,179` Challenge/Submit).
  - go-qrdb provides `node.WithPeerAttestationGate` (`sdk/go/node/node.go:210`, installed in the auth chain at `pkg/auth/wiring/wiring.go:428`).
  - It is wired: `pkg/server/peer_gate.go` installs the gate with `WithPeerAttestationGate`, keeps evidence in a qrdb DAO, and serves REST `/peer-attestation/*`.
- `sdk/go` re-exports one option, `WithAttestedCallerGate(policy)`.
- The PCR policy comes from the embedder (go-quicbaas's reference-values store). xkms ships no golden values.
- Seams:
  - consumes go-qrdb's peer-attestation hook;
  - provides go-quicbaas (gate option);
  - provides gtp (proxy, VPN and admission compose over it).

## 2. Trust roots (`trust-roots`) and image signing (`image-signing`)

**Trust-root service.**
- One persisted, purpose-classified root store: CA, TCG EK, Android, IDevID and image signer.
- It lives on a qrdb DAO and is served as module verbs.
- It is built from xkey's truststore (§5).
- Peergate, image verification, VM attestation and go-quicbaas appraisal all read it.

**Image signing (`pkg/image`).**
- The signer key is a KMS `crypto.Signer` (TPM, PKCS#11 or cloud), never a key file.
- Its certificate comes from `TrustedCA`'s code-signing profile (`profile_codesigning.go:81`).
- Output:
  - a DSSE envelope over an in-toto statement, with the image digest as subject;
  - pushed as an OCI 1.1 referrer, with the `sha256-<hex>.att` tag as fallback (cosign verify-attestation reads both);
  - an optional RFC 3161 timestamp;
  - every signature appended to the transparency log.
- `VerifyImage` checks against the trust-root service and replaces go-quicbaas's Tier 0 `ImageSignature` (`container_trust.go:71`).

**Signature verification in `pkg/signing`.**
- `pkg/signing` signs (`signer.go`) and verifies (`Verify`, `verify.go:42`).
- The verify half is gtp's manifest RSA check, and it also takes ML-DSA keys:
  - PKCS#1 v1.5 over SHA-256, SHA-384 or SHA-512;
  - ML-DSA over the message itself, under the empty context;
  - any other key type or hash refused with a typed error.
- The source is three copies in gtp: `manifest/signer.go:214,430` and `verifier.go:252`, all `rsa.VerifyPKCS1v15`.
- The verify half calls the one existing RSA verify, `types.SimpleVerifier` (`pkg/types/types.go:3722`, PKCS#1 v1.5 at :3757). It adds no second implementation.
- gtp's five tests move with it: `TestManifestSignerVerifySignature`, `TestVerifyManifestSignature`, `TestManifestVerifierVerifySignature`, `TestQuickVerify`, `TestExtractPublicKeyFromManifest`.
- The manifest format and its AK-key extraction (`verifier.go:487`) stay in gtp and call `sdk/go` signing.

## 3. Workload identity (`workload-identity`)

**The tenant is the SPIFFE trust domain** (`spiffe://<tenant>/<kind>/<name>`). go-qrdb accepts the form.

**Today.**
- `x509-svid` profile: `profile_ipsec_svid.go:38` (one URI SAN, 1h default, 24h max).
- `SignCSRWithSPIFFE` stamps `spiffe://<tenant>/<kind>/<name>` under the cluster trust domain, which no tenant may equal (`service_adapter.go:62`); the `x509-svid` profile refuses a SPIFFE ID whose trust domain is not the tenant in OU[0] (`profile_ipsec_svid.go:244`).
- go-qrdb v0.51 `TenantFromClientCert` reads that form under the cluster trust-domain pin and requires the SAN and OU[0] to name the same tenant; ACME admin mTLS (`auth_mtls.go:143`) and PIV login (`handlers_auth.go:446`) both resolve the tenant through it.

**Design.**
- `SignCSRWithSPIFFE` stamps the tenant as the trust domain.
- The SVID is issued through ACME at deploy, kind `svc`, and also carries the tenant in OU[0].
- Each tenant's trust bundle is its own CA, because strict isolation already gives every tenant one. A compromise stays inside one tenant.
- go-quicbaas verifies against the tenant's bundle. Cross-tenant calls need explicit SPIFFE federation.
- Tenant IDs must be valid trust-domain names (lowercase letters, digits, `.`, `-`, `_`), as go-qrdb's tenant-ID rules guarantee.
- No migration is needed in alpha.
- The tenant key is `Subject.OrganizationalUnit[0]`:
  - go-qrdb sets it at `pkg/cert/default_provider.go:472,574` and reads it at `pkg/auth/mtls.go:233`;
  - go-xkms reads it at `pkg/auth/mtls.go:289`, through go-qrdb's `TenantFromClientCert`;
  - permanentIdentifier is untouched;
  - the X.509 subject OU carries the tenant on every layer.

**Seams.** Consumes go-qrdb's per-tenant trust-domain verification. Provides go-quicbaas with SVIDs.

## 4. Transparency log (`transparency-log`)

**Built on go-qrdb's verifiable-log type** (#722, `pkg/vlog`, in the go-qrdb release go-xkms pins). go-xkms ships no log, Merkle-tree or proof code.

**Entry kinds.**
- xkms appends three itself:
  - `cert-issued`: SHA-256 of the certificate, serial, profile, tenant;
  - `image-signed`: image digest, envelope digest, signer;
  - `revoked`: serial, reason.
- A fourth, `external`, is appended by the layers above under the caller's SPIFFE ID. go-quicbaas uses it for admissions, deployments and policy changes.
- The layers above also append, under the caller's SPIFFE ID, `manifest-head`, `manifest-declaration`, the revocation of each (`manifest-head-revoked`, `manifest-declaration-revoked`) and `validation-registry-revision`. Every one carries the SHA-256 of its document, never the document ([engineering contract](../transparency-log/engineering.md)).

**API.**
- Verbs: append; read the signed tree head; inclusion proof; consistency proof.
- New permissions follow go-qrdb's built-in role placement.

**Head signing (correction 5).** Normative in the `transparency-log` row of [SPEC.md](../SPEC.md). The checkpoint format and its algorithm registry are implemented in `pkg/ca/checkpoint` ([engineering contract](../transparency-log/engineering.md)); the `HeadSignerProvider` over the CA key is in `pkg/ca/tlog`, and the server passes it to its go-qrdb node.
- go-xkms implements go-qrdb's `HeadSignerProvider` (#722 §6). For the transparency log it returns a signer over the CA key, the `crypto.Signer` the SPEC row names.
- The checkpoint body is a C2SP tlog-checkpoint ([c2sp-tlog-checkpoint.md](../references/c2sp-tlog-checkpoint.md) §Note text), carried in a C2SP signed note ([c2sp-signed-note.md](../references/c2sp-signed-note.md) §Format, §Signatures). Both are pinned at C2SP commit `e5746a0b`.
- The signing algorithm is never hardcoded:
  - configuration chooses the key, which may be any key go-xkms offers: RSA, ECDSA, Ed25519 or the PQC algorithms;
  - an application extending go-xkms registers its own algorithm.
- The note's key-type encoding is extended per algorithm:
  - an algorithm with an assigned signature type byte uses it ([c2sp-signed-note.md](../references/c2sp-signed-note.md) §Signature types);
  - every other algorithm, built-in or registered, uses the `0xff` byte followed by its own identifier (same section).

## 5. Moves

Each move is made with history and tests, wired at the destination, and the copy is removed in the source repository's own PR.

| Source | Destination | Kept | Already at the destination |
|---|---|---|---|
| go-xkey/pkg/attestation `verifier.go` | pkg/attestation `purpose.go` (moved, #1548) | purpose-pooled checks on the one `Verifier` (`WithTrustStore`), `VerifyPurposeChain`, `BuildTrustPool` | EK `evidence/ekcert.go:87`, Android `android/extension.go:830`, IDevID `peer/devid.go:150` |
| go-xkey/pkg/attestation `device.go` | pkg/attestation `android_device.go`, pkg/attestation/android `device.go` (moved, #1548) | `VerifyAndroidDeviceKey`, `AndroidDeviceTrust`, `ParseDERChain`, `VerifiedTrustAnchor`, `FormatTrustAnchor`; boot-state, key-origin and application checks | `android.VerifyKeyAttestation` (`android/extension.go:830`) |
| go-xkey/pkg/truststore | pkg/attestation/truststore (moved, `trust-roots`) | `TrustStore`, `CertPurpose` taxonomy and quarantine, `ClassifyCertificate`, import, `DAOStore` | embedded Google root (`config.go:30`) |
| go-xkey/pkg/pairing `noise.go` | pkg/trust/bootstrap `noise_session.go` (moved): interactive Noise XX session | session and key helpers | static-key helpers (`noise_server.go:75-91`) |
| go-xkey/pkg/pairing wire protocol | `pkg/pairingproto` (moved, decision below) | the protocol `pkg/backend/phone` and `pkg/api/transport/usb` use | nothing |
| xkey virtual FIDO2 authenticator | `pkg/fido2/virtualdevice` (moved, decision below) | the authenticator and virtual device that `pkg/webauthn/client` and `cmd/xkmsctl` use | CTAP2 types in pkg/fido2 |
| gtp pkg/image | pkg/image (moved) | reference parsing, registry referrer push, RFC 3161 client, tests | nothing |
| gtp pkg/attestation/vm, **the whole package with its tests** | pkg/attestation/vm | all 9 files; the test table below | quote and AK cert in `pkg/attestation/evidence` |
| gtp manifest RSA verify | pkg/signing `verify.go` (moved, §2) | the check, its 5 tests | `types.SimpleVerifier` |
| go-quicbaas `ca_service_adapter*.go`, `fleet_cert_issuer.go`, `acme_service.go`, `server_cert_sans.go` | pkg/ca, pkg/acme | `CrossSignRoot`, `IssuerChainPEM`, device-identity dispatcher (EK/AK/IDevID), by-serial get/revoke/list, fleet-node issuer and bundle, ACME order facade, server-TLS cert reissue | the rest already re-exports go-xkms |
| go-quicbaas `pkg/certstore` `KVStoreCertStorage` | nothing kept, reasoned below | — | `storage.CertAdapter` |

**Decision: root stops importing xkey.**
- Done: root no longer requires xkey, which is its own repository, go-xkey.
- The pairing wire protocol is in `pkg/pairingproto` and the virtual FIDO2 authenticator in `pkg/fido2/virtualdevice`.

### pkg/attestation/vm

Not moved yet: the package does not exist in go-xkms. go-quicbaas has no copy. Where the code is to be wired:
- The package is wired at the destination to go-xkms's own types:
  - `go-quicbaas/sdk/go/xkms/ca` OIDs → `evidence/akcert.go:33,37`;
  - `xkmssdk.KeyAttributes` → `pkg/types/types.go:1142`.
- `quote.go` and `akcert.go` call `pkg/attestation/evidence`, so quote and AK-certificate verification have one implementation.
- The package keeps what evidence lacks:
  - `akpublic.go`;
  - the attestor and verifier;
  - evidence and types;
  - the declared-scheme check and the IAK scheme names.

Two behaviours differ. go-xkms's fail-closed behaviour wins in both, and the test moves inverted:
- **nil roots:** gtp skips the chain check (`vm/akcert.go:51`); go-xkms refuses (`evidence/akcert.go:128`).
- **declared scheme:** gtp checks only the declared scheme (`vm/quote.go:92`); go-xkms tries PKCS1v15, then PSS (`evidence/quote.go:240-257`). The declared-scheme check is kept as the stricter one and added to evidence.

**Tests, one by one, against go-xkms's coverage.**

`quote_test.go`

| gtp test | go-xkms coverage |
|---|---|
| `_RoundTrips` (:115) | partial: `TestVerifySignature_RawECDSAAndRSA` (evidence/quote_test.go:235), `TestVerifyQuote_ECDSA` (:157). The RSA-SHA384 and PSS max-salt cases move. |
| `_DeclaredSchemeIsTheOneChecked` (:160), `_SchemeKeyMismatch` (:176) | not covered; move |
| `_FailsClosed` (:208) | partial: `TestVerifySignature_Failures` (:272), `TestVerifyQuote_Failures` (:359). The unknown-algorithm case moves. |
| `TestQuoteSignatureAlgorithm_*` (:251, :263, :274) | not covered; move |
| `_UnsupportedKeyType` (:293) | covered: `TestVerifySignature_Failures` (:272) |
| `TestParseQuoteNonce`, `_InvalidData`, `TestVerifyQuoteNonce` (:310, :319, :330) | covered: `TestVerifyQualifyingData` (:347), `TestParseQuote_Failures` (:293) |
| `TestVerifyQuotePCRDigest`, `_Mismatch` (:345, :355) | covered: `TestVerifyPCRValues` (:327) |
| `_UnsupportedBank` (:390), `TestParseQuoteAttest_WrongType` (:418) | covered: `TestParseQuote_Failures` (:293) |
| `TestQuotePCRDigest_*` (:443, :460) | partial: the sorted-index case moves |

`akcert_test.go`

| gtp test | go-xkms coverage |
|---|---|
| `_RestrictedAndChainedPasses` (:107), `_MissingRestrictedIsRefused` (:124), `_UntrustedIssuerIsRefused` (:145) | covered: `TestVerifyAKCertificate` (evidence/cert_test.go:111) |
| `_NoPoliciesAtAllIsRefused` (:137) | covered: `TestCarriesVerifiedTPMRestricted` (:191) |
| `_ExpiredIsRefused` (:156) | not covered; move |
| `_NilRootsSkipsChainButNotTheAttribute` (:164) | not covered; moves inverted (refused) |
| `_GarbageIsRefused` (:178) | covered: `TestParseCertificatesPEM_Failures` (:184) |
| `TestAKCertErrors_Messages` (:193) | moves with the package's error types |

The other test files:
- `akpublic_test.go` (7 tests) moves; evidence has no counterpart.
- `verifier_test.go`:
  - `_VerifyEKCertificate` (:644) is covered by `TestVerifyEKCertificate` (cert_test.go:228).
  - Freshness, host binding (`_HostBindingValidation` :763) and the declared scheme in `_VerifyQuote`/`_VerifyAttestation` (:206, :522) move.
  - The lifecycle and helper tests move.
- `attestor_test.go` (7), `errors_test.go` (27) and `types_test.go` (19) move with their code.

### KVStoreCertStorage: nothing kept

- `go-quicbaas/pkg/certstore/kvstore_storage.go:49` has no callers. Nothing imports the package.
- It is a second certificate datastore over go-quicbaas's KVStore, which the one-datastore rule removes.
- Every method is already in go-xkms's `storage.CertAdapter` (`pkg/storage/certadapter.go`): `SaveCert` :48, `GetCert` :66, `DeleteCert` :86, `SaveCertChain` :97, `GetCertChain` :122, `ListCerts` :142, `CertExists` :154, `Close` :164.
- The only difference is the chain encoding: length-prefixed DER instead of a PEM blob. That is encoding, not behaviour, so nothing is kept.
- The go-quicbaas change compares its test cases against `pkg/storage`'s CertAdapter tests and moves any case not covered there before removing the file.

**What stays where it is.**
- In xkey: device binding and pairing policy, SAS, the message loop, transports, OS cert-store install.
- In gtp: workload PCR producers and the manifest format, re-pointed to `sdk/go`.
- go-quicbaas's own: podman, the registry and the container attestor.

## 6. HSM self-defence (`hsm-self-defence`, future)

- Consumes `hsm-device-protocol` (#1573).
- Two predetermined responses:
  - **lockdown**, the default: key operations and unseal are refused until a tenant quorum-signed unlock;
  - **key wipe**: the backend's tenant keys are zeroized. It is refused without a corroborating deterministic signal.
- Responses, the custom script and the unlock statement are tenant-signed SUIT envelopes, verified against `trust-roots` (signer OU[0] = tenant). go-xkms owns their format, writes them and signs them.
- On a wipe the device powers its Linux side off first; xkmsd deletes the keys at its next start, before it opens the key store.
- Every response is logged to `transparency-log`.
- Signal enforcement and policy selection are on the device:
  - the M7, through System Manager/EdgeLock;
  - the A55 NPU, which selects among the signed policies.

## Seams (a row on both sides)

- **go-qrdb provides:** peer-attestation (`attested-caller-gate`) and the verifiable log, with its `HeadSignerProvider` (`transparency-log`).
- **go-quicbaas:**
  - consumes the gate option, SVIDs, `VerifyImage`, tlog append and `trust-roots`;
  - provides the PCR policy.
- **gtp consumes:** the gate, `sdk/go/evidence`, pkg/attestation/vm and `pkg/signing` verify.
- **trusted-imx95 provides:** the HSM device side.

## Order after the rows

1. attested-caller-gate
2. trust-roots
3. xkey fold-ins and the root→xkey cut
4. pkg/attestation/vm and the pkg/signing verify
5. image-signing
6. go-quicbaas CA pieces
7. transparency-log
8. workload-identity

The HSM rows stay future.
