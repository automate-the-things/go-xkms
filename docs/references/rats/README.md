# RATS and attestation specifications

> **Status: REFERENCE** · Last verified: 2026-12-28
> Index of the remote-attestation specifications kept in `docs/references/rats/` and the code that implements each.

The IETF RATS, EAT, CoRIM, CMW, CSR-attestation and ACME device-attestation
specifications this project implements against, kept locally byte for byte
as published. The rules for an entry, the digests and the list of replaced
documents are in [../README.md](../README.md).

- `rfc9334.txt` — IETF RFC 9334, "Remote ATtestation procedureS (RATS)
  Architecture", January 2023. The roles and evidence model of `pkg/attestation`: the
  evidence primitives in `pkg/attestation/evidence` (re-exported by
  `sdk/go/evidence`), the signed reference values in
  `pkg/attestation/refvalue`, and the verifier in
  `pkg/attestation/appraisal`.
- `rfc9711.txt` — IETF RFC 9711, "The Entity Attestation Token (EAT)",
  April 2025. Errata: 8528, 8771, 8776, 8782 and 8783. The `ueid` and `eat_nonce` claims: `pkg/attestation/dice` reads and produces
  them in the UCCS evidence of a DICE alias certificate, the verifier in
  `pkg/attestation` checks the `eat_nonce` echo, and
  `pkg/acme/challenges/device-attest-01` matches the `ueid` against its
  device registry. `pkg/attestation/dice` also reads the `oemid`, `hwmodel`,
  profile, `submods` and `measurements` claims.
- `rfc9781.txt` — IETF RFC 9781, "A Concise Binary Object Representation
  (CBOR) Tag for Unprotected CBOR Web Token Claims Sets (UCCS)", May 2025.
  `pkg/attestation/dice` (`uccs.go`) reads and produces the UCCS claims set
  of the tcg-dice-UCCS-evidence extension, and
  `pkg/acme/challenges/device-attest-01` reads it from the possession CSR.
- `rfc9782.txt` — IETF RFC 9782, "Entity Attestation Token (EAT) Media
  Types", May 2025. Not yet implemented.
- `rfc9999.txt` — IETF RFC 9999, "Remote ATtestation procedureS (RATS)
  Conceptual Message Wrapper (CMW)", July 2026. Erratum: 9088 (§6 and
  §9.6.2). Not yet implemented.
- `rfc10013.txt` — IETF RFC 10013, "Entity Attestation Token (EAT) Measured
  Component", July 2026. Not yet implemented.
- `rfc9683.txt` — IETF RFC 9683, "Remote Integrity Verification of Network
  Devices Containing Trusted Platform Modules" (RIV), December 2024. The
  TPM attestation path: `pkg/tpm2` produces the TPM2_Quote (`TPM2.Quote`),
  `pkg/attestation/evidence` verifies the quote, the AK and EK chains and
  the event log, and the verifier in `pkg/attestation/appraisal` appraises
  it.
  go-quicbaas consumes the verifier as go-qrdb's attested-caller gate
  through `sdk/go` `WithAttestedCallerGate` (SPEC attested-caller-gate).
- `draft-ietf-rats-ear-07.txt` — IETF draft-ietf-rats-ear, revision 07,
  27 November 2026, "EAT Attestation Results". Pinned at this revision;
  compliance means this revision until the RFC is published. The form of the
  signed attestation results of `pkg/attestation/results` (SPEC row
  `attestation-results`): the profile identifier, the status tiers and the
  trustworthiness vector of each layer. Not followed yet: the results do not
  state the profile ([plan 2820](../../plans/2820.md), slice 4).
- `draft-ietf-rats-ar4si-11.txt` — IETF draft-ietf-rats-ar4si, revision 11,
  31 October 2026, "Attestation Results for Secure Interactions". Pinned at
  this revision; compliance means this revision until the RFC is published.
  The claims of the trustworthiness vector and the values of its four tiers
  (SPEC row `attestation-results`).
- `draft-ietf-rats-corim-12.txt` — IETF draft-ietf-rats-corim, revision 12,
  1 November 2026, "Concise Reference Integrity Manifest". Pinned at this revision;
  compliance means this revision until the RFC is published. The signed
  CoRIM reference values of `pkg/attestation/refvalue`, re-exported by
  `sdk/go/evidence`, which the verifier in `pkg/attestation/appraisal`
  appraises against. Not followed yet: `pkg/attestation/refvalue` reads and
  writes one signer (§4.2.1) and not several (§4.2.3), and does not compare
  the integer range and the value matchers this revision adds to a
  measurement.
- `draft-ietf-lamps-csr-attestation-35.txt` — IETF
  draft-ietf-lamps-csr-attestation, revision 35, 7 December 2026, "Use of
  Remote Attestation with Certificate Signing Requests". Pinned at this
  revision; compliance means this revision until the RFC is published. CSR
  attestation at issuance in `pkg/ca` and `pkg/acme`. Not followed yet: the
  draft's attestation attribute (§4.3) is not implemented. Issuance is gated
  today by the key-binding invariants of `pkg/attestation` and by
  device-attest-01's possession CSR, which carries TCG DICE evidence.
- `draft-ietf-acme-device-attest-10.txt` — IETF
  draft-ietf-acme-device-attest, revision 10, 10 August 2026, "Automatic
  Certificate Management Environment (ACME) Device Attestation Extension". Pinned at
  this revision; compliance means this revision until the RFC is
  published. The device-attest-01 challenge of
  `pkg/acme/challenges/device-attest-01`, served by `pkg/acme/server` and
  answered by `pkg/acme/client`. go-quicbaas composes it through `sdk/go`
  `AssemblePossessionCSR` (SPEC acme-issuance).
