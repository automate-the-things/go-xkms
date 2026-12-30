# Attestation Evidence — Engineering

> **Status: NORMATIVE** · Feature: `attestation-evidence` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/attestation/evidence`

| Name | Purpose |
|---|---|
| `ParseQuote(attest []byte) (*Quote, error)` | parse and structurally check a TPMS_ATTEST quote |
| `(*Quote).VerifySignature(key, sig) error` | RSA PKCS#1 v1.5 / PSS, ECDSA DER or raw r‖s, under the quote's hash |
| `(*Quote).VerifyQualifyingData(expected) error` | constant-time extraData check |
| `(*Quote).VerifyPCRValues(map[int][]byte) error` | reported set equals selection; values hash to the signed digest |
| `(*Quote).Covers(idx) bool` | whether a register was quoted |
| `VerifyQuote(QuoteInput) (*Quote, error)` | all four checks in order |
| `ComparePCRs(proven, reference) error` | proven values against reference values |
| `BankDigestSize(bank) (int, bool)` | accepted banks and their register size |
| `ParseCertificatesPEM(pem) (leaf, intermediates, error)` | split a PEM bundle |
| `VerifyAKCertificate(leaf, extra, AKCertificateOptions) (crypto.PublicKey, error)` | AK chain + verifiedTPMRestricted |
| `CarriesVerifiedTPMRestricted(cert) bool` | policy check, both OID forms |
| `ParseEKCertificateChain(raw) (leaf, intermediates, error)` | DER or PEM bundle |
| `VerifyEKCertificate(leaf, intermediates, EKCertificateOptions) error` | EK chain + tcg-kp-EKCertificate |
| `HasEKCertificateEKU(cert) bool`, `StripEKCertificateQuirks(cert)` | the two EK helpers |
| `ParseEventLog(data []byte) (*EventLog, error)` | strict crypto-agile log parser |
| `(*EventLog).Replay(bank) (map[int][]byte, error)` | registers the log touches |
| `(*EventLog).ReplayWith(bank, []Substitution) (map[int][]byte, error)` | replay with another digest in place of named events, to predict a PCR value |
| `VerifyEventLog(log, bank, quoted) error` | log explains quoted values |
| `ResetValue(pcr, size) []byte` | power-on value (0x00, or 0xFF for PCRs 17–22) |
| `FormatIndices(indices []int) string` | PCR indices as `[0,1,7]` |
| `ParseIMA(data []byte) (*IMALog, error)` | binary IMA list, templates `ima-ng`, `ima-sig`, `ima-modsig` and `ima-buf` |
| `(*IMAEntry).Kind() IMAEntryKind` | whether the entry's data is that of a file (`IMAKindFile`), a buffer (`IMAKindBuffer`) or either (`IMAKindUnknown`); the template name is not proven |
| `(*IMALog).Replay(hash, pcr, quoted) (*IMAReplay, error)` | the point at which the list reaches the quoted register |
| `HasVirtualTPMPolicy(cert) bool` | whether an EK or AK certificate is one of a virtual TPM |
| `HostEKDigest(pub)`, `VirtualTPMSubject(vmID, digest)`, `ParseVirtualTPMSubject(subject)` | the virtual TPM's EK subject, which names its host's EK |

Constants: `ClassForged`, `ClassAbsent`, the `Check*` names,
`EventNoAction`, `MaxEventDataSize`, `MaxEvents`, `MaxAlgorithms`, `IMAPCR`
(10), `IMATemplateNG`, `IMATemplateSig`, `IMATemplateModsig`,
`IMATemplateBuf`, `MaxIMASize`, `MaxIMAEntries`, `MaxIMAPath`.
OIDs: `OIDTCGVerifiedTPMRestricted`, `OIDTCGVerifiedTPMRestrictedPolicy`,
`OIDTCGKpEKCertificate` (pkg/ca's `OIDTCGKpEKCertificate` is this value),
`OIDVirtualTPMPolicy`.

## Errors

- `*Error{Class, Check, Reason, Cause}` for every quote, certificate and
  event-log check. `errors.Is(err,
  ErrForged)` / `errors.Is(err, ErrAbsent)` match by class.
- `*EventLogError{Offset, Event, Reason}` for a log that does not parse;
  matches `ErrEventLogMalformed`. Offsets are absolute byte offsets.
- `*SubstitutionError{PCR, Ordinal, Reason}` for a substitution `ReplayWith`
  cannot apply.
- The IMA sentinels `ErrIMAMalformed`, `ErrIMALimit`, `ErrIMATemplate` (as
  `*IMATemplateError`), `ErrIMAReplay`, `ErrIMABank` and `ErrIMAUnavailable`,
  and `ErrVirtualTPMSubject`. They carry no class.

## Invariants

- No SHA-1 bank is accepted, for quotes or replay.
- A quote must select exactly one bank; multi-bank and empty selections are
  absences.
- Replay never extends EV_NO_ACTION. A StartupLocality event sets PCR 0's
  initial value to its locality; every other register starts at zero. A
  StartupLocality event after PCR 0 was set or extended is refused as forged.
- `VerifyEKCertificate` refuses a CA certificate as forged.
- Event-log digest sizes come only from the Spec ID header; a record naming
  an undeclared algorithm, or the same algorithm twice, is malformed.

## Event-log replay scope

The parser and replay cover the SRTM log a PC Client firmware produces. A
DRTM log, and H-CRTM sequences beyond the StartupLocality initial value, are
not replayed; a quoted register 17–22 the log does not touch is compared
against its reset value.

## Signed reference values (CoRIM)

`VerifySigned(data, VerifyOptions) (*Manifest, error)` requires exactly one
trust source, otherwise `ErrTrustSource`:

- `PublicKey` — a pinned signer key; or
- `Roots` (plus optional `Intermediates`) — the signer chain is taken from the
  COSE `x5chain` header (label 33; protected preferred, unprotected accepted per
  RFC 9360), verified at `Now` with `ExtKeyUsageAny`, and the signature is
  verified under the leaf key.

Both the corim-meta signature validity and the unsigned CoRIM's RIM validity
are enforced when present (`ErrNotYetValid`, `ErrExpired`). With an
`OperatorPolicy` or `TenantPolicy` in the options, the signature's algorithm and
key are checked against it first: a retired or unlisted algorithm is
`cryptoagility.ErrAlgorithmRetired` or `cryptoagility.ErrNoAllowedAlgorithm`.
Every other failure wraps a sentinel: `ErrMalformed`, `ErrSignerChain`, `ErrSignature`, `ErrTrustSource`,
`ErrNotYetValid`, `ErrExpired`.

`(*Manifest).PCRDigests(hash)` follows the TPM CoRIM convention of uint
measurement keys as PCR indices and returns, per PCR, every digest of the
requested SHA-2 hash. An index above 23 is `ErrPCRIndex`, a wrong-length digest
`ErrDigestLength`, and a hash other than SHA-256, SHA-384 or SHA-512
`ErrUnsupportedHash`. A reference value whose class carries an index is a
component, the digest of one boot event, and is skipped here;
`(*Manifest).ComponentDigests(hash)` returns those. `(*Manifest).Registers()` and
`RegisterDigests(name, hash)` return the values of the named registers of a
confidential guest (`snp-measurement`, `snp-host-data`, `tdx-mrtd`, `tdx-rtmr0`
to `tdx-rtmr3`); any other text key is `ErrRegisterName`. Results never alias the
decoded CoRIM.

Types: `VerifyOptions`, `Manifest` (`ID`, `Profile`, `Signer`, `NotBefore`,
`NotAfter`, `ReferenceValues`, `SoftwareTags`), `ReferenceValue`, `Environment`, `Measurement`
(exact `SVN` and `MinSVN` kept apart), `MeasurementKey`, `Digest` (with
`Hash()`), and the `KeyKind*` constants.

## SDK

`sdk/go/evidence` aliases the quote, certificate and event-log names above, the
CoRIM names listed in [api.md](api.md), plus `pkg/tpm2`
`VerifyCertify`, `VerifyCertifyByCertificate`, `VerifyCertifyRaw`,
`CertifyVerification`, `VerifyCertifyOptions` and the `ErrCertify*`
sentinels, and `pkg/attestation/peer` `VerifyIAK`, `VerifyIDevID`,
`IsIAK`, `IsIDevID`, `DevIDPolicy`. It does not alias the IMA and virtual TPM
names, `Substitution`, `SubstitutionError` or `ErrRegisterName`.

## Tests

`pkg/attestation/evidence` builds real TPMS_ATTEST structures with go-tpm
and signs them with software ECDSA P-256/P-384 and RSA keys; event logs are
built byte-for-byte by a test writer (Spec ID header with SHA-1, SHA-256 and
SHA-384, a StartupLocality event, post-code and separator events) and replay
is checked against hand-computed values. Every malformed-log rule has a case.
Run with `make test-pkg`-style invocations or
`go test ./pkg/attestation/evidence/`.

## device-security-event-evidence

The detail behind the `device-security-event-evidence` row of [SPEC.md](../SPEC.md); the design is [architecture.md](architecture.md#device-security-event-record).

- EAT registers no security-event claim, so the submodule's claim key is go-xkms's own until one is registered.
- A CMW wrapper (RFC 9999 §3.1, §3.3) adds no protection of its own (§8.1).
- Once a UCCS leaves the Secure Channel it is unprotected data, and when it is forwarded it counts as originating at the forwarder (RFC 9781 §4).
