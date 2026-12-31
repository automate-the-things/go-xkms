# Reference specifications

> **Status: REFERENCE** · Last verified: 2026-12-28
> Index of the public specifications kept in `docs/references/` or linked from it, and the code that implements each.

Public specification documents this project implements against. Nothing here
is proprietary; each entry is a publicly published standard, kept locally so
implementation work does not depend on the publisher's site staying up. An
entry that says no copy is kept links its text instead and gives the SHA-256.
That is so for a text with example private keys that a secret scan reports,
among others: a text is kept unchanged or not at all.

Each entry names the document's revision and date, the documents that update
it, and its verified technical errata. An updating document has a copy here
only where this repository implements it. "Not followed yet" names the code
that does not meet the text; the code is changed under the SPEC row that owns
it. [SHA256SUMS](SHA256SUMS) holds the digest of every copy, those in `rats/`
and `suit/` and the figures too; the pages go-xkms wrote itself have none.
`.gitattributes` keeps every copy byte for byte in a checkout.
`internal/buildgates/docs_references_index_test.go` keeps this index, the
copies and the digests together.

## Replaced documents

No Go or TypeScript source and no page under `docs/` cites a name in the
first column. `docs/SPEC.md`, `docs/plans/` and this folder are left out.

| Replaced | Current |
|---|---|
| `RFC 7234` | `rfc-9111.txt` |
| `RFC 8152` | `rfc-9052.txt`, `rfc-9053.txt` |
| `RFC 8446` | `rfc-9846.txt` |
| `draft-ietf-rats-corim-11` | `rats/draft-ietf-rats-corim-12.txt` |
| `csr-attestation-29` | `rats/draft-ietf-lamps-csr-attestation-35.txt` |
| `EK Credential Profile v2.6` | `TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.7.pdf` |
| `Platform Attribute Credential Profile` | `TCG-Platform-Certificate-Profile-v2.1.pdf` |
| `CSD01` (the PKCS#11 3.2 draft) | `pkcs11-3.2.html` |

RFC 5246 and RFC 6962 are obsoleted too and stay: every public log speaks
version 1 of Certificate Transparency, and RFC 6962 encodes its signed
structures by RFC 5246 §4. Only `pkg/acme/ct` and the pages on it cite
RFC 5246. TLS itself is RFC 9846.

## Documents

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
    PUBLISHED"). PDF added under the licence above. It is the current
    version. Version 1.00 r12 stays beside it because `pkg/tpm2`, `pkg/ca` and
    `pkg/attestation/peer` are written to that text and cite its sections;
    §7.2.1 to §7.2.4 there are §7.3.4 to §7.3.7 here, §7.3.1, §7.3.2 and
    §7.3.3 are §7.4.2, §7.4.3 and §7.4.1, and §7.3.4 to §7.3.7 are §7.4.4 to
    §7.4.7. The policy digests are the same. Not followed yet: the
    templates for RSA 3072 and RSA 4096 (§7.4.4.7, §7.4.4.8), the persistent
    handles and certificate indexes (§7.3, tables 2 to 5), and `hwSerialNum`
    in upper case (§8.1).
  - `TCG-EK-Credential-Profile-for-TPM-Family-2.0-Level-0-v2.7.pdf` — TCG
    "EK Credential Profile For TPM Family 2.0; Level 0", Version 2.7,
    16 March 2026, PUBLISHED. PDF added under the licence above. It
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
      P384) and §5 (Template L-1, §5.3.3; annex B until version 2.6).

    Not followed yet: the list of algorithms (§3.2.11.2) and the version for
    post-quantum support (§3.2.11.3) in an EK certificate are not read, and
    ML-KEM and ML-DSA endorsement keys are not supported.
  - `TCG-Virtualized-Trusted-Platform-Architecture-v1.0-r0.26.pdf` — TCG
    "Virtualized Trusted Platform Architecture Specification", Specification
    Version 1.0 Revision 0.26, 27 September 2011, TCG PUBLISHED. PDF added
    under the licence above. Informative for `pkg/ca/tcg_vtpm_ek.go`
    (`VTPMEKIssuer`): the vTPM's EK certificate is issued only after the
    host platform's attestation result affirms (`checkHostResult`), the
    layered attestation of §4.2.3 Attestation and §4.4 Attestation
    Components (§4.4.4 Deep Attestation Layer Bindings).
  - `TCG-Platform-Certificate-Profile-v2.1.pdf` — TCG "Platform Certificate
    Profile", Version 2.1, 12 January 2026, PUBLISHED. PDF added under the
    licence above. It replaces the "Platform Attribute Credential Profile"
    1.0. go-xkms issues and reads no platform certificate; `pkg/ca/tcg_oids.go`
    and `pkg/certstore/types.go` name its identifiers. Not followed yet:
    - `OIDTCGKpPlatformCertificate` (2.23.133.8.2) has the name of the older
      profile; the ASN.1 module calls it tcg-kp-PlatformAttributeCertificate
      and adds tcg-kp-PlatformKeyCertificate (2.23.133.8.4);
    - `OIDTCGCredentialType` is 2.23.133.2.23 and
      `OIDTCGCredentialSpecification` 2.23.133.2.24, where the module gives
      2.23.133.2.23 to tcgCredentialSpecification and 2.23.133.2.25 to
      tcgCredentialType;
    - tcg-at-platformManufacturer, tcg-at-platformModel and
      tcg-at-platformVersion are used under 2.23.133.2.4 to 2.23.133.2.6,
      which the TCG OID Registry, Version 1.00 (20 December 2024), lists as
      deprecated, with 2.23.133.5.1.1, 5.1.2, 5.1.4 and 5.1.5 in their place;
      the Credential Profiles for TPM Family 1.2 (next entry) registered them. They stay: a device's model is
      carried under its identifier (the project owner's decision, company
      ruling 2424).
  - TCG "Credential Profiles For TPM Family 1.2; Level 2", Specification
    Version 1.2 Revision 8, 3 July 2013, Published. Not kept here: its licence
    page allows copies "for internal use only". Read it at
    https://trustedcomputinggroup.org/wp-content/uploads/Credential_Profiles_V1.2_Level2_Revision8.pdf.
    SHA-256 of the file this repository was written against:
    `0e2e29fe37a9774224bcfe7c412a51e9a444a75e08df77fad61a56395d0abe30`. §5
    registers tcg-at-platformManufacturer, tcg-at-platformModel and
    tcg-at-platformVersion as attributes 4, 5 and 6 of 2.23.133.2, and §3.1.4
    gives each a UTF8String with a value of the manufacturer's. `pkg/ca` writes
    a device's model under the second (`CreatePlatformModelExtension`).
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
- AMD's and Intel's specifications of confidential virtual machines. They are
  named here and not copied. AMD's two carry a Specification Agreement that
  forbids copying the text and giving it to others, and Intel's carry no
  licence to copy. Each entry gives the publisher's address and the SHA-256 of
  the file read there, so a changed file shows.
  - AMD publication 58019, "Secure VM Service Module for SEV-SNP Guests",
    Revision 1.01, March 2026.
    https://docs.amd.com/v/u/en-US/58019.pdf, SHA-256
    `fc991157b5b87ccf80efc00f4863995dc33fcf97afef906f218e0e0868c3df6e`.
    Section 7 gives the attestation calls and the report data, SHA-512 of the
    nonce and the manifest; section 8.3 the vTPM service's manifest, versions 0
    and 1. Not yet implemented ([plan 2892](../plans/2892.md), slice 5).
  - AMD publication 56860, "SEV Secure Nested Paging Firmware ABI
    Specification", Revision 1.60, November 2026.
    https://docs.amd.com/v/u/en-US/56860_PUB_SEV_SNP, SHA-256
    `8a40edc58d4829604671b80cd45581387c95134d2e35c6b948ee29fb4b246d9a`.
    Section 7.3 gives the attestation report (table 27) that
    `pkg/attestation/vmevidence/snp.go` reads.
  - Intel, "Intel TDX Data Center Attestation Primitives (Intel TDX DCAP):
    Quote Generation Library and Quote Verification Library", Revision 0.9,
    July 2026.
    https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf,
    SHA-256 `b96db0704cf44c53a69a424f1987cc6d13efd1f8d765ea3c0b23e7e96a03bb76`.
    Appendix A.3 gives the quote of version 4, which
    `pkg/attestation/vmevidence/tdx.go` reads, and appendix A.4 the quote of
    version 5. The revision number stays the same from issue to issue: the date
    and the sum tell them apart.
  - Intel, "Intel TDX Module Architecture Application Binary Interface (ABI)
    Reference Specification", 348551-009US, November 2026.
    https://cdrdv2-public.intel.com/865802/intel-tdx-module-abi-spec-348551009.pdf,
    SHA-256 `c95f80ba7739047331d8f9963093bd1241b0c6a2af6ea1889a46d4994d696560`.
    Section 3.9.2 defines the report a quote is made from, and section 3.9.7
    the measurements and runtime registers of the guest in it. The TDX
    appraisal of [plan 2892](../plans/2892.md), slice 4.
- `DWG_Smart-Card_CCID_Rev110.pdf` — USB Implementers Forum, "Universal Serial
  Bus Device Class: Smart Card CCID", revision 1.1, 22 April 2005. No package
  here implements CCID framing; the virtual USB CCID smartcard is part of
  [go-xkey](https://github.com/automate-the-things/go-xkey/tree/main/docs/usb).
- `kmip-spec-v2.1-os.html` with its figures in `kmip-spec-v2.1-os_files/`,
  `kmip-spec-v1.4-os.pdf` — OASIS "Key Management
  Interoperability Protocol Specification", version 2.1, OASIS Standard,
  14 December 2020, and version 1.4, OASIS Standard, 22 November 2017.
  `pkg/escrow/kmip` is the KMIP client, built on `github.com/ovh/kmip-go`.
  Version 1.4 stays because the client speaks it. Not followed yet: the
  client offers 1.0 to 1.4 and no 2.1.
- `kmip-profiles-v2.1-os.pdf` — OASIS "Key Management Interoperability Protocol
  Profiles", version 2.1, OASIS Standard, 14 December 2020
  (<https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.pdf>).
  The rows `kmip-server` and `kmip-backend` take from it the operations of each
  profile and its test cases.
- `kmip-spec-v3.0-csd02.pdf`, `kmip-profiles-v3.0-csd02.pdf` — OASIS "Key
  Management Interoperability Protocol Specification" and "Profiles", version 3.0,
  Committee Specification Draft 02, 7 May 2026 and 21 May 2026
  (<https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf>,
  <https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.pdf>).
  A draft and no standard. It gives ML-KEM, ML-DSA and SLH-DSA values of their
  own, and the rows `kmip-server` and `kmip-backend` follow this revision beside
  2.1 and mark it as a draft. A new revision replaces these files together with
  the code that follows it.
- `NIST.SP.800-73pt1-5.pdf`, `NIST.SP.800-73pt2-5.pdf`,
  `NIST.SP.800-73pt3-5.pdf` — NIST SP 800-73 revision 5, "Interfaces for
  Personal Identity Verification", parts 1-3, July 2024, the PIV card
  application and data model `pkg/factor/piv` and `pkg/pivcert` target.
- `rfc-9846.txt` — IETF RFC 9846, "The Transport Layer Security (TLS)
  Protocol Version 1.3", July 2026. It obsoletes RFC 8446, RFC 5246, RFC 5077,
  RFC 6961, RFC 7627 and RFC 8422; the version on the wire is the same.
  Erratum: 9040 (§E.2). `pkg/attestation/peer` takes its binding from the
  exporter (§7.5), and `pkg/cryptoagility` names the signature schemes
  (§4.3.3) and groups (§4.3.7). Not followed yet: the limit on the use of a
  key (§5.5) is not held by go-xkms; it waits for go-qrdb's functions.
- `rfc-5280.txt` — IETF RFC 5280, "Internet X.509 Public Key Infrastructure
  Certificate and Certificate Revocation List (CRL) Profile", May 2008, copied
  verbatim from https://www.rfc-editor.org/rfc/rfc5280.txt. Updated by RFC 6818,
  8398, 8399, 9549, 9598, 9608, 9618, 9925 and 10007. Errata: 5802, 5938, 6414,
  7661 and 9259. §4.1.2.5 gives `99991231235959Z` for a certificate with no
  well-defined expiration date, and names a device's certificate that binds its
  model and serial number to its key as the example (`tcgNotAfter`,
  `pkg/ca/tcg.go`).
- `rfc-5246.txt` — IETF RFC 5246, "The Transport Layer Security (TLS) Protocol
  Version 1.2", August 2008. Obsoleted by RFC 8446 and RFC 9846, updated by
  RFC 5746, 5878, 6176, 7465, 7507, 7568, 7627, 7685, 7905, 7919, 8447, 9155
  and 10015. Errata: 1585, 2643, 2864, 2865, 3122, 3123, 4109, 4507, 4750 and
  4912. Kept for the encoding of RFC 6962's signed structures alone: §4.7
  gives the digitally-signed element that `verifyDigitallySigned`
  (`pkg/acme/ct/verify.go`) checks on a signed certificate timestamp.
- `rfc-5869.txt` — IETF RFC 5869, "HMAC-based Extract-and-Expand Key
  Derivation Function (HKDF)", May 2010, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc5869.txt. §2.2–§2.3 derive the OP-TEE TA's
  sealing key from its hardware unique key
  (see [../optee-sealed-blob/README.md](../optee-sealed-blob/README.md)).
- `rfc-6962.txt` — IETF RFC 6962, "Certificate Transparency", June 2013.
  Obsoleted by RFC 9162. Erratum: 3686. `pkg/acme/ct` submits to the logs
  (§4.2 add-pre-chain) and verifies the timestamps they return (`VerifySCT`);
  `pkg/ca` issues the §3.1 precertificate.
- `rfc-9162.txt` — IETF RFC 9162, "Certificate Transparency Version 2.0",
  December 2021, Experimental. No code implements it: it changes the format of
  the submission and of the timestamp, and no public log serves it.
- `rfc-8555.txt` — IETF RFC 8555, "Automatic Certificate Management
  Environment (ACME)", March 2019, the protocol `pkg/acme/server` implements.
  Errata: 5729, 5732, 5983, 6364, 7565 and 8883.
  [RFC_8555_COMPLIANCE.md](RFC_8555_COMPLIANCE.md) maps each section to its
  implementation and conformance test.
- `rfc-8737.txt` — IETF RFC 8737, "Automated Certificate Management
  Environment (ACME) TLS Application-Layer Protocol Negotiation (ALPN)
  Challenge Extension", February 2020, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc8737.txt. Section 3 is the `tls-alpn-01`
  challenge of row `acme-issuance`.
- `rfc-6455.txt` — IETF RFC 6455, "The WebSocket Protocol", December 2011,
  copied verbatim from https://www.rfc-editor.org/rfc/rfc6455.txt. Updated by
  RFC 7936, RFC 8307 and RFC 8441 (WebSocket over HTTP/2, not used here).
  Errata: 3150 and 3433. The browser SSH console
  of `pkg/ssh/console` is served over it; §4.2.2's SHA-1
  `Sec-WebSocket-Accept` is why `upgradeWS` refuses the handshake under
  `GODEBUG=fips140=only` (see [../fips/engineering.md](../fips/engineering.md)).
- `rfc-9052.txt` — IETF RFC 9052, "CBOR Object Signing and Encryption (COSE):
  Structures and Process", August 2022, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9052.txt. Updated by RFC 9338
  (countersignatures, not used here). The OP-TEE TA sealed blob is a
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
  Initial Algorithms", August 2022, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9053.txt. Updated by RFC 9864. §2.1 fixes the ECDSA signature
  encoding `I2OSP(R, n) | I2OSP(S, n)` that `XKMSService.SignOTAImage` returns
  for the OTA_AUTH image signature; every other signature stays
  ASN.1 DER.
- `rfc-9883.txt` — IETF RFC 9883, "An Attribute for Statement of Possession
  of a Private Key", October 2025, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc9883.txt. The proof of possession in a
  request for the certificate of a key that cannot sign (SPEC row `pq-x509`).
- IETF RFC 9935, "Internet X.509 Public Key Infrastructure - Algorithm
  Identifiers for the Module-Lattice-Based Key-Encapsulation Mechanism
  (ML-KEM)", March 2026. Not kept here, because it prints example private keys
  that a secret scan reports; read it at
  https://www.rfc-editor.org/rfc/rfc9935.txt. SHA-256 of the text this
  repository was written against:
  `9a369bca93a613d0b89b8f4ed119ba9ded91c00acd97ae5b9a2f9b3f02e49b4f`. The form
  of an ML-KEM certificate (SPEC row `pq-x509`).
- `rfc-7517.txt`, `rfc-7518.txt` — IETF RFC 7517, "JSON Web Key (JWK)", and
  RFC 7518, "JSON Web Algorithms (JWA)", both May 2015, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc7517.txt and
  https://www.rfc-editor.org/rfc/rfc7518.txt. RFC 7518 is updated by RFC 9864;
  its erratum is 8526 (§3.4.5). `rest.SessionSigningJWK`
  (`pkg/api/rest/session_jwk.go`) publishes the session-token signing key as an
  RFC 7517 §4 JWK whose EC members follow RFC 7518 §6.2.1 and whose `alg` is
  RFC 7518 §3.4 `ES256`. Its `kid` (§4.5) is `jwk.SPKIKeyID`, the value every
  session token's `kid` header carries.
- `rfc-8554.txt`, `rfc-9858.txt` — IETF RFC 8554, "Leighton-Micali Hash-Based
  Signatures", April 2019, and RFC 9858, "Additional Parameter Sets for HSS/LMS
  Hash-Based Signatures", October 2025, copied verbatim from
  https://www.rfc-editor.org/rfc/rfc8554.txt and
  https://www.rfc-editor.org/rfc/rfc9858.txt. Errata: 7409 (RFC 8554 §6.4) and
  8749 (RFC 9858 §A.3). `pkg/quantum/hsslms` verifies the signatures of
  RFC 8554 §4 to §6 with the parameter sets of both, and its `testdata/` holds
  the vectors of RFC 8554 Appendix F and RFC 9858 Appendix A.
- `NIST.SP.800-208.pdf` — NIST SP 800-208, "Recommendation for Stateful
  Hash-Based Signature Schemes", October 2020. §4 gives the LMS and HSS
  parameter sets `pkg/quantum/hsslms` accepts and requires one hash function
  for a whole HSS key; §8.1 allows signing only in a hardware module that keeps
  the private key, which is why the package only verifies.
- `rfc-9864.txt` — IETF RFC 9864, "Fully-Specified Algorithms for JSON Object
  Signing and Encryption (JOSE) and CBOR Object Signing and Encryption
  (COSE)", October 2025. It updates RFC 7518, RFC 8037 and RFC 9053. Not
  followed yet: `pkg/cryptoagility/registry.go`, `pkg/auth/jwtalg.go`,
  `pkg/encoding/jwt` and `pkg/attestation` know `EdDSA` and the COSE numbers
  -7, -8, -35 and -36, and neither accept nor write the fully specified names.
- `rfc-9111.txt` — IETF RFC 9111, "HTTP Caching", June 2022. The caching rules that
  `pkg/attestation/android/statuslist_http.go` applies to the Android
  attestation status list.
- `android-key-attestation.md` — the Android documentation page on key
  attestation, with the certificate revocation status list that
  `pkg/attestation/android/revocation.go` checks. Retrieved 2026-12-28.
- `NIST.SP.800-76-2.pdf` — NIST SP 800-76-2, "Biometric Specifications for
  Personal Identity Verification", July 2013.
- `NIST.SP.800-78-5.pdf` — NIST SP 800-78-5, "Cryptographic Algorithms and Key
  Sizes for Personal Identity Verification", July 2024.
- `pkcs11-3.2.html` with its figures in `pkcs11-spec-v3.2-os_files/`,
  `pkcs11-v3.0-to-v3.2-changes.md` — OASIS "PKCS #11
  Specification Version 3.2", OASIS Standard, 3 June 2026, and its changes
  from 3.0, the API `pkg/pkcs11` and `cmd/pkcs11-module` implement.
- `c2sp-tlog-checkpoint.md`, `c2sp-signed-note.md` — C2SP "Transparency Log
  Checkpoints" and "Note" (signed note), copied verbatim from
  https://github.com/C2SP/C2SP at commit
  `e5746a0bcda86413310119abb2972e6f78c374fa`, 12 October 2026. The transparency-log
  checkpoint format and its signature key-type encoding (SPEC row
  `transparency-log`).
- `oci-distribution-spec-v1.1.1.md` — the Open Container Initiative
  "Distribution Specification", v1.1.1, 29 January 2025, copied verbatim from
  https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md. `scripts/ci-registry.sh` `remote_digest` looks a CI image up
  under "Pulling manifests" (a `GET` of `/v2/<name>/manifests/<tag>`, its
  `Accept` list, `404 Not Found` for a manifest the repository lacks) and
  digests the returned manifest itself, since the `Docker-Content-Digest`
  header is optional ("Legacy Docker support HTTP headers").
- `distribution-token-auth.md` — CNCF Distribution "Token Authentication
  Specification", copied verbatim from https://github.com/distribution/distribution
  (`docs/content/spec/auth/token.md` at tag `v3.0.0`, 3 April 2025). The `401` challenge,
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
- `suit/` — the IETF SUIT algorithm profiles, and a link to the SUIT manifest
  they belong to, indexed in [suit/README.md](suit/README.md).
- `rats/` — the IETF RATS, EAT, CoRIM, CMW, CSR-attestation and ACME
  device-attestation specifications, indexed in [rats/README.md](rats/README.md).
