# Reference specifications

> **Status: REFERENCE** · Last verified: 2026-12-27
> Index of the public specifications kept in `docs/references/` and the code that implements each.

Public specification documents this project implements against. Nothing here
is proprietary; each entry is a publicly published standard, kept locally so
implementation work does not depend on the publisher's site staying up.

- TCG documents. Every TCG PDF below is the publisher's file, added
  unmodified with its "Disclaimers, Notices, and License Terms" page in
  place. Each one's licence page (page ii, or page 1 of the v1.10 and later
  layout) carries this sentence, which is what allows the copy here (the
  2017 Provisioning Guidance words it "TCG documents"; its entry quotes it):

  > You may not copy or reproduce the document or distribute it to others
  > without written permission from TCG, except that you may freely do so for
  > the purposes of (a) examining or implementing TCG specifications or (b)
  > developing, testing, or promoting information technology standards and
  > best practices, so long as you distribute the document with these
  > disclaimers, notices, and license terms.

  - `TCG-TPM-2.0-Keys-for-Device-Identity-and-Attestation-v1.00-r12.pdf` —
    TCG "TPM 2.0 Keys for Device Identity and Attestation", Version 1.00
    Revision 12, 8 October 2021, PUBLISHED. PDF added under the licence
    above. IAK/IDevID key templates, the TCG-CSR-IDEVID enrollment
    structure, and the identity provisioning strategies `pkg/tpm2`
    implements (`ParseIdentityProvisioningStrategy`).
  - `TPM-2.0-Keys-for-Device-Identity-and-Attestation-v1.10r9_pub.pdf` —
    the same TCG specification, Version 1.1 (file revision v1.10 r9),
    23 April 2025, PUBLISHED (its footer reads "Version 1.1 | 23/04/2025 |
    PUBLISHED"). PDF added under the licence above. Kept alongside v1.00
    r12 rather than replacing it: this project's IAK/IDevID code was
    implemented and is tested against r12, and the two revisions are
    compared here before any migration, not silently swapped.
  - `TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.6.pdf` — TCG
    "EK Credential Profile For TPM Family 2.0; Level 0", Version 2.6,
    4 December 2024, PUBLISHED. PDF added under the licence above. It
    governs:
    - `pkg/ca/profiles.go` EK profile (`NewTCGEndorsementKeyProfile`,
      `tcgEndorsementKeyUsage`, `tcgEKCertificateExtKeyUsage`) and the EK
      issuance of `pkg/ca/tcg.go` (`IssueEKCertificate`): §3.2.9 Subject
      Alternative Name (the TPM manufacturer, model and version
      directoryName), §3.2.15 Key Usage (keyEncipherment for an RSA EK,
      keyAgreement for an ECC EK), §3.2.16 Extended Key Usage
      (tcg-kp-EKCertificate), §3.2.11 Subject Directory Attributes
      (tcg-at-tpmSpecification), and §2.2 for the endorsement intermediate
      that signs EK certificates;
    - `pkg/ca/tcg_vtpm_ek.go` vTPM EK certificate (`VTPMEKIssuer`): §3.2;
    - the device-attest-01 TPM checks of `pkg/acme/challenges/device-attest-01`,
      `pkg/acme/client/tpm.go` and `pkg/acme/server/handlers/order_finalize.go`:
      §3.2.9;
    - the EK certificate NV indices and default EK templates of
      `pkg/tpm2` (`provision.go`, `activation_key.go`, `config.go`):
      §2.2.2 NV Index Handles (Low Range §2.2.2.4: 0x01c00002 RSA 2048,
      0x01c0000a ECC NIST P256; High Range §2.2.2.5.1: 0x01c00016 ECC NIST
      P384) and Annex B (Template L-1, B.3.3). That code cites these as
      "v2.1 §2.2.1.4"; v2.1 is not kept here, and v2.6 §2.2.2 carries the
      same handle values.
  - `TCG-Virtualized-Trusted-Platform-Architecture-v1.0-r0.26.pdf` — TCG
    "Virtualized Trusted Platform Architecture Specification", Specification
    Version 1.0 Revision 0.26, 27 September 2011, TCG PUBLISHED. PDF added
    under the licence above. Informative for `pkg/ca/tcg_vtpm_ek.go`
    (`VTPMEKIssuer`): the vTPM's EK certificate is issued only after the
    host platform's attestation result affirms (`checkHostResult`), the
    layered attestation of §4.2.3 Attestation and §4.4 Attestation
    Components (§4.4.4 Deep Attestation Layer Bindings).
  - `TCG-Platform-Attribute-Credential-Profile-v1.0-r16.pdf` and
    `TCG-Platform-Attribute-Credential-Profile-v1.0-r16-Errata-v1.0.pdf` —
    TCG "Platform Attribute Credential Profile", Specification Version 1.0
    Revision 16, 16 January 2018, Published, and its Errata Version 1.0,
    5 February 2018, Published (the current published version and errata
    on the TCG site). Both PDFs added under the licence above. Its §4
    ASN.1 module defines tcg-kp-PlatformCertificate (2.23.133.8.2), which
    `pkg/ca/tcg_oids.go` and `pkg/certstore/types.go`
    (`OIDTCGKpPlatformCertificate`) name; §3.1.4 Name Attributes gives the
    platform attributes. The profile defines those platform attributes
    under tcg-common (2.23.133.5.1.x: tcg-at-platformModel is
    2.23.133.5.1.4), not the tcg-attribute arc (2.23.133.2.4 to
    2.23.133.2.6) that `pkg/certstore/types.go` and `pkg/ca/tcg.go` use for
    tcg-at-platformManufacturer, tcg-at-platformModel and
    tcg-at-platformVersion.
  - `TCG-TPM-v2.0-Provisioning-Guidance-v1.0-r1.0.pdf` — TCG "TCG TPM v2.0
    Provisioning Guidance", Version 1.0 Revision 1.0, 15 March 2017,
    Published: the TCG guidance on the TPM provisioning roles and the
    credentials each one issues. PDF added under its own licence page, which
    reads "You may not copy or reproduce the document or distribute it to
    others without written permission from TCG, except that you may freely
    do so for the purposes of (a) examining or implementing TCG documents or
    (b) developing, testing, or promoting information technology standards
    and best practices, so long as you distribute the document with these
    disclaimers, notices, and license terms." It governs:
    - who creates the EK and its EK certificate: §7.4.1 Endorsement Primary
      Keys names the EK Creator (the TPM Manufacturer, the Platform
      Manufacturer or the Platform Owner) and defers the EK template to the
      EK Credential Profile above; `pkg/ca/tcg.go` (`IssueEKCertificate`)
      issues as an EK Creator would;
    - the reserved persistent handles of `pkg/tpm2/types.go` (`ekIndex`
      0x81010001, `srkIndexRSA2048` 0x81000001, `idevIDKey` 0x81020000) and
      `pkg/tpm2/config.go` defaults: §7.8 NV Memory, Table 2 (EK 0x81010001,
      EK Certificate 0x01C00002, SRK 0x81000001, IDevID Key 0x81020000,
      IDevID Certificate 0x01C90000). `pkg/tpm2/provision.go` also cites
      Table 2 for 0x81010002 as the ECC EK; Table 2 lists only 0x81010001;
    - `pkg/tpm2/provision.go` (`Provision`): §11.1 Provisioning the TPM, and
      §7.6 Golden Measurements;
    - `pkg/tpm2/storagekey.go` SRK template: §7.5.1 Storage Primary Key
      (SRK) Templates; IDevID keys: §7.4.2.
- `DWG_Smart-Card_CCID_Rev110.pdf` — USB Implementers Forum, "Universal Serial
  Bus Device Class: Smart Card CCID", revision 1.10. No package here implements
  CCID framing; the virtual USB CCID smartcard is part of
  [go-xkey](https://github.com/automate-the-things/go-xkey/tree/main/docs/usb).
- `kmip-spec-v1.4-os.pdf` — OASIS "Key Management Interoperability Protocol
  Specification", version 1.4. `pkg/escrow/kmip` is the KMIP client, built on
  `github.com/ovh/kmip-go`.
- `NIST.SP.800-73pt1-5.pdf`, `NIST.SP.800-73pt2-5.pdf`, `NIST-SP-800-73pt3.pdf`
  — NIST SP 800-73, "Interfaces for Personal Identity Verification", parts
  1-3, the PIV card application and data model `pkg/factor/piv` and
  `pkg/pivcert` target.
- `rfc-5246.txt` — IETF RFC 5246, "The Transport Layer Security (TLS) Protocol
  Version 1.2". §4.7 gives the digitally-signed element that
  `verifyDigitallySigned` (`pkg/acme/ct/verify.go`) checks on a signed
  certificate timestamp.
- `rfc-5869.txt` — IETF RFC 5869, "HMAC-based Extract-and-Expand Key
  Derivation Function (HKDF)", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc5869.txt. §2.2–§2.3 derive the OP-TEE TA's
  sealing key from its hardware unique key
  (see [../optee-sealed-blob/README.md](../optee-sealed-blob/README.md)).
- `rfc-6962.txt` — IETF RFC 6962, "Certificate Transparency". `pkg/acme/ct`
  submits to the logs (§4.2 add-pre-chain) and verifies the timestamps they
  return (`VerifySCT`); `pkg/ca` issues the §3.1 precertificate.
- `rfc-8555.txt` — IETF RFC 8555, "Automatic Certificate Management
  Environment (ACME)", the protocol `pkg/acme/server` implements.
  [RFC_8555_COMPLIANCE.md](RFC_8555_COMPLIANCE.md) maps each section to its
  implementation and conformance test.
- `rfc-8737.txt` — IETF RFC 8737, "Automated Certificate Management
  Environment (ACME) TLS Application-Layer Protocol Negotiation (ALPN)
  Challenge Extension", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc8737.txt. Section 3 is the `tls-alpn-01`
  challenge of row `acme-issuance`.
- `rfc-6455.txt` — IETF RFC 6455, "The WebSocket Protocol", copied verbatim
  from https://www.rfc-editor.org/rfc/rfc6455.txt. The browser SSH console
  of `pkg/ssh/console` is served over it; §4.2.2's SHA-1
  `Sec-WebSocket-Accept` is why `upgradeWS` refuses the handshake under
  `GODEBUG=fips140=only` (see [../fips/engineering.md](../fips/engineering.md)).
- `rfc-9052.txt` — IETF RFC 9052, "CBOR Object Signing and Encryption (COSE):
  Structures and Process", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9052.txt. The OP-TEE TA sealed blob is a
  tagged COSE_Encrypt0 (§5.2) whose AEAD input is the §5.3 `Enc_structure`
  (see [../optee-sealed-blob/README.md](../optee-sealed-blob/README.md)).
- `rfc-8949.txt` — IETF RFC 8949, "Concise Binary Object Representation
  (CBOR)", December 2020, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc8949.txt; one verified technical erratum
  (EID 8589, section 5.6.1). The deterministic encoding of section 4.2.1 is the
  form of the self-defence payloads (SPEC row `hsm-self-defence`,
  [plan 2655](../plans/2655.md) slice 1). Not yet implemented.
- `rfc-8610.txt`, `rfc-9682.txt` — IETF RFC 8610, "Concise Data Definition
  Language (CDDL)", June 2019, and RFC 9682, "Updates to the Concise Data
  Definition Language (CDDL) Grammar", November 2024, which updates it, copied
  verbatim from https://www.rfc-editor.org/rfc/rfc8610.txt and
  https://www.rfc-editor.org/rfc/rfc9682.txt. The notation of the self-defence
  payload schema ([plan 2655](../plans/2655.md) slice 1). Not yet implemented.
- `rfc-9053.txt` — IETF RFC 9053, "CBOR Object Signing and Encryption (COSE):
  Initial Algorithms", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9053.txt. §2.1 fixes the ECDSA signature
  encoding `I2OSP(R, n) | I2OSP(S, n)` that `XKMSService.SignOTAImage` returns
  for the OTA_AUTH image signature; every other signature stays
  ASN.1 DER.
- `rfc-9883.txt` — IETF RFC 9883, "An Attribute for Statement of Possession
  of a Private Key", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9883.txt. The proof of possession in a
  request for the certificate of a key that cannot sign (SPEC row `pq-x509`).
- `rfc-9935.txt` — IETF RFC 9935, "Internet X.509 Public Key Infrastructure -
  Algorithm Identifiers for the Module-Lattice-Based Key-Encapsulation
  Mechanism (ML-KEM)", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9935.txt. The form of an ML-KEM
  certificate (SPEC row `pq-x509`).
- `rfc-7517.txt`, `rfc-7518.txt` — IETF RFC 7517, "JSON Web Key (JWK)", and
  RFC 7518, "JSON Web Algorithms (JWA)", copied verbatim from
  https://www.rfc-editor.org/rfc/rfc7517.txt and
  https://www.rfc-editor.org/rfc/rfc7518.txt. `rest.SessionSigningJWK`
  (`pkg/api/rest/session_jwk.go`) publishes the session-token signing key as an
  RFC 7517 §4 JWK whose EC members follow RFC 7518 §6.2.1 and whose `alg` is
  RFC 7518 §3.4 `ES256`. Its `kid` (§4.5) is `jwk.SPKIKeyID`, the value every
  session token's `kid` header carries.
- `rfc-8554.txt`, `rfc-9858.txt` — IETF RFC 8554, "Leighton-Micali Hash-Based
  Signatures", and RFC 9858, "Additional Parameter Sets for HSS/LMS Hash-Based
  Signatures", copied verbatim from https://www.rfc-editor.org/rfc/rfc8554.txt
  and https://www.rfc-editor.org/rfc/rfc9858.txt. `pkg/quantum/hsslms` verifies
  the signatures of RFC 8554 §4 to §6 with the parameter sets of both, and its
  `testdata/` holds the vectors of RFC 8554 Appendix F and RFC 9858 Appendix A.
- `NIST.SP.800-208.pdf` — NIST SP 800-208, "Recommendation for Stateful
  Hash-Based Signature Schemes", October 2020. §4 gives the LMS and HSS
  parameter sets `pkg/quantum/hsslms` accepts and requires one hash function
  for a whole HSS key; §8.1 allows signing only in a hardware module that keeps
  the private key, which is why the package only verifies.
- `rfc-9111.txt` — IETF RFC 9111, "HTTP Caching". The caching rules that
  `pkg/attestation/android/statuslist_http.go` applies to the Android
  attestation status list.
- `android-key-attestation.md` — the Android documentation page on key
  attestation, with the certificate revocation status list that
  `pkg/attestation/android/revocation.go` checks.
- `NIST.SP.800-76-2.pdf` — NIST SP 800-76-2, "Biometric Specifications for
  Personal Identity Verification".
- `NIST.SP.800-78-5.pdf` — NIST SP 800-78-5, "Cryptographic Algorithms and Key
  Sizes for Personal Identity Verification".
- `pkcs11-3.2.html`, `pkcs11-v3.0-to-v3.2-changes.md` — OASIS PKCS#11
  Cryptographic Token Interface, version 3.2, and its changes from 3.0, the
  API `pkg/pkcs11` and `cmd/pkcs11-module` implement.
- `c2sp-tlog-checkpoint.md`, `c2sp-signed-note.md` — C2SP "Transparency Log
  Checkpoints" and "Note" (signed note), copied verbatim from
  https://github.com/C2SP/C2SP at commit
  `e5746a0bcda86413310119abb2972e6f78c374fa`. The transparency-log
  checkpoint format and its signature key-type encoding (SPEC row
  `transparency-log`).
- `oci-distribution-spec-v1.1.1.md` — the Open Container Initiative
  "Distribution Specification", v1.1.1, copied verbatim from
  https://github.com/opencontainers/distribution-spec (`spec.md` at tag
  `v1.1.1`). `scripts/ci-registry.sh` `remote_digest` looks a CI image up
  under "Pulling manifests" (a `GET` of `/v2/<name>/manifests/<tag>`, its
  `Accept` list, `404 Not Found` for a manifest the repository lacks) and
  digests the returned manifest itself, since the `Docker-Content-Digest`
  header is optional ("Legacy Docker support HTTP headers").
- `distribution-token-auth.md` — CNCF Distribution "Token Authentication
  Specification", copied verbatim from https://github.com/distribution/distribution
  (`docs/content/spec/auth/token.md` at tag `v3.0.0`). The `401` challenge,
  token request and `Bearer` retry `remote_digest` follows when a registry
  asks for a token (GHCR, Gitea).
- Web Authentication and CTAP, by link and digest: no copy is kept here. The
  digest is the SHA-256 of the HTML file as the publisher served it on
  2026-12-29.
  - W3C "Web Authentication: An API for accessing Public Key Credentials
    Level 3", W3C Recommendation, 25 August 2026,
    https://www.w3.org/TR/2026/REC-webauthn-3-20260825/, SHA-256
    `157030c980d44a3ce4b1ec5bcfaa16790c7dfefac20709af6ed2b11c7120970b`.
    `pkg/attestation/keyuse` verifies a registration in the attestation
    statement format `packed` with the certificates of the authenticator's
    maker, and reads the user verification flag of its authenticator data
    (SPEC row `vault-factor-rule`, [plan 4132](../plans/4132.md)).
  - FIDO Alliance "Client to Authenticator Protocol (CTAP)", version 2.3,
    Proposed Standard, 26 February 2026,
    https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html,
    SHA-256 `5426f9d2420991b3d33532bffe1272356b20420085ac4ddfabb5becbf3f4f393`.
    Its extension `hmac-secret` gives one output with user verification and
    another without, on which the vault passkey of plan 4132 relies.
- `suit/` — the IETF SUIT manifest and its algorithm profiles, indexed in
  [suit/README.md](suit/README.md).
- `rats/` — the IETF RATS, EAT, CoRIM, CMW, CSR-attestation and ACME
  device-attestation specifications, indexed in [rats/README.md](rats/README.md).
