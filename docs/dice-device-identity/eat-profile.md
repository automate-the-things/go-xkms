# DICE Device Identity — EAT Profile for trusted-firmware Devices

> **Status: NORMATIVE** · Feature: `dice-device-identity` · Repo: `go-xkms` · Issue: #2933 · Last verified: 2026-12-27

go-xkms is the Verifier (RFC 9334 §3) for trusted-firmware's DICE devices.
This document is the EAT profile (RFC 9711 §6) those devices declare: what a
device puts in its claims set, how it is carried and protected, and how
go-xkms appraises it. It is a **full** profile (RFC 9711 §6.2): a Verifier
that follows it can decode, verify and check the freshness of every claims
set a conforming device sends, so it may be named in `eat_profile`.

`pkg/attestation/dice` reads and appraises claims sets of this profile
(`VerifyClaimsSetTrustedFirmware`, `AppraiseModelLayers`) and appraises a
device's hardware against the tier endorsements the caller gives it
(`AppraiseHardware`, §4.4), and `pkg/attestation/results` signs the
appraisal as an EAR (`IssueDICE`, §4.4); reading the endorsement from a
CoRIM is a later slice of the same row. ACME's device-attest-01
does not accept this profile yet (see [Migration](#migration)).

## 1. Identifier

The profile is identified by an OID in go-xkms's private arc
`1.3.6.1.4.1.29377`. The arc already holds `.101.*` (certificate extensions,
[certificate-authority/engineering.md](../certificate-authority/engineering.md))
and `.200.1` (a test CoMID class). This profile opens `.102` for EAT profiles:

| Item | Value |
|------|-------|
| Arc for EAT profiles | `1.3.6.1.4.1.29377.102` |
| This profile, revision 1 | **`1.3.6.1.4.1.29377.102.1`** (evidence files always a list, §6) |
| This profile, revision 2 | **`1.3.6.1.4.1.29377.102.2`** (one layer a bare file-entry, §6); content bytes end `66 02`, CBOR `4A 2B 06 01 04 01 81 E5 41 66 02` |
| DER content bytes (10) | `2B 06 01 04 01 81 E5 41 66 01` |
| DER encoding (12) | `06 0A 2B 06 01 04 01 81 E5 41 66 01` |
| CBOR in `eat_profile` (11) | `4A 2B 06 01 04 01 81 E5 41 66 01` |
| Claim with its key (14) | `19 01 09` `4A 2B 06 01 04 01 81 E5 41 66 01` |

RFC 9711 §4.3.2 lets `eat_profile` (claim 265) be a URI or an OID, and §7.2.1
encodes an OID as the RFC 9090 `oid` type **without the tag number**: a CBOR
byte string (major type 2) holding the DER content bytes, no `06` identifier
and no length octet of its own. The device sends the 11 bytes in the table's
CBOR row. A Verifier refuses the same content bytes under RFC 9090 tag 111
(`D8 6F 4A ...`, 13 bytes), as it refuses any tag in a claims set: each
claims set has one encoding.

A later revision of this profile that changes anything a device sends takes
the next number in the arc; a number is never reused. Revision 2 (`.102.2`)
changes one thing a device sends: one measured layer is a bare file-entry
where revision 1 (`.102.1`) sends a list of one (§6). go-xkms reads both
revisions, each by its own rule, chosen by the OID the claims set names
(`ProfileTrustedFirmware`, `ProfileTrustedFirmware2`), so a producer and a
verifier upgrade independently; it refuses any other OID in `eat_profile`
as an unknown profile (`VerifyClaimsSetTrustedFirmware`,
`pkg/attestation/dice/eat_profile.go`; `TestEATProfile_OneProfileOID`). A
new device sends `.102.2`. A
claims set has exactly one encoding: the whole set and each claim in core
deterministic encoding (§5), and any other encoding is refused.

## 2. Measured layers (fs-names)

Each measured layer is one file-entry in the evidence (§6) and one in the
reference (§7), named by its CoSWID `fs-name`:

| fs-name | What it measures |
|---------|------------------|
| `boot` | The boot stage. Present only where the boot stage hands a measurement over to the next layer; a boot ROM that measures nothing has no `boot` entry. |
| `fw` | The firmware image (trusted-firmware itself). |
| `app` | The application image only. It never carries the firmware's hash: a device whose application and firmware are one image measures that image as `fw` and has no `app` entry. |
| `s` | The TrustZone secure side (the secure-world image, for example TF-M). |
| `m7` | The i.MX 95 Cortex-M7 co-processor image. |
| `ta` | An OP-TEE trusted application. |

**The layer set is a per-image constant.** Which fs-names an image sends is
fixed when the image is built and is the same set the image's reference lists
(§7); a device never adds or drops a layer at run time. A layer whose
measurement is missing at run time (a stage that did not hand its digest over,
a co-processor that did not start) is still sent, with 32 zero bytes as its
digest. The all-zero digest never matches a reference: a reference whose
digest for a layer is 32 zero bytes is refused as malformed, so the layer
fails appraisal rather than passing by accident.

The recommended layout is three layers, `boot`, `fw` and `app`; a TrustZone
image sends `s` in place of, or beside, `boot`.

## 3. oemid and hwmodel

### oemid (claim 258)

The value of `oemid` is **open: it is an owner question.** RFC 9711 §4.2.3
allows three forms and requires a receiver to handle all of them; this
profile allows two:

- an IANA Private Enterprise Number (§4.2.3.3), a CBOR unsigned integer
  (major type 0), or
- a random 16-byte OEM ID (§4.2.3.1), a CBOR byte string of 16 bytes.

The IEEE form (§4.2.3.2) is not used. Whichever form the owner picks, every
trusted-firmware device sends that one value.

### hwmodel (claim 259)

`hwmodel` is unique only within its `oemid` (RFC 9711 §4.2.4): the pair
(`oemid`, `hwmodel`) is the global identifier of a product, and the Verifier
always reads and compares the two together. The same `hwmodel` bytes under a
PEN `oemid` and under a random `oemid` name two different products, and a
reference or endorsement is keyed on the pair. `hwmodel` is sent only with
`oemid`, as §4.2.4 requires.

**One `hwmodel` per board and root.** The root of trust is part of the model:
the same board with a secure element and without one is two models. The value
is a CBOR byte string of **3 bytes**:

| Byte | Meaning |
|------|---------|
| 0-1 | Board number, unsigned 16-bit, big-endian. 0 is reserved. |
| 2 | Crypto tier (the values of §4). |

Encoded, the claim is `19 01 03 43 <b0> <b1> <tier>` (7 bytes). The Verifier
treats the bytes as opaque (RFC 9711 §4.2.4): it compares them for equality
with the endorsement's model (§4.3) and does not decode the tier from them.
The tier it reports comes from the endorsement.

Boards are trusted-firmware's `boards/` directory, numbered in name order:

| Board | No. | Tier | hwmodel | Note |
|-------|----:|------|---------|------|
| atmega2560 | 1 | 1 software | `00 01 01` | AVR, keys in flash |
| atmega2560 | 1 | 2 secure element | `00 01 02` | AVR with ATECC608A |
| atmega328p | 2 | 1 software | `00 02 01` | AVR |
| atmega328p | 2 | 2 secure element | `00 02 02` | AVR with ATECC608A |
| atmega32u4 | 3 | 1 software | `00 03 01` | AVR |
| atmega32u4 | 3 | 2 secure element | `00 03 02` | AVR with ATECC608A |
| attiny85 | 4 | 1 software | `00 04 01` | AVR |
| attiny85 | 4 | 2 secure element | `00 04 02` | AVR with ATECC608A |
| esp32-qemu | 5 | 2 secure element | `00 05 02` | ESP32, eFuse HMAC (emulated) |
| esp32p4-poe | 6 | 2 secure element | `00 06 02` | ESP32, eFuse HMAC |
| frdm-imx95-m7 | 7 | 5 SoC enclave | `00 07 05` | i.MX 95, EdgeLock ELE |
| frdm-mcxn947 | 8 | 4 TrustZone | `00 08 04` | Cortex-M33 with TrustZone; tier by kind, unconfirmed |
| mps2-an500 | 9 | 1 software | `00 09 01` | Cortex-M7 FPGA image, no TrustZone; tier by kind, unconfirmed |
| mps2-an505 | 10 | 4 TrustZone | `00 0A 04` | Cortex-M33 with TrustZone; tier by kind, unconfirmed |
| nrf54l15-dk | 11 | 4 TrustZone | `00 0B 04` | Cortex-M33 with TrustZone; tier by kind, unconfirmed |
| nucleo-h563zi | 12 | 4 TrustZone | `00 0C 04` | STM32H5 under TF-M |
| rp2350-pico2w | 13 | 4 TrustZone | `00 0D 04` | RP2350 |
| stm32h573i-dk | 14 | 4 TrustZone | `00 0E 04` | STM32H5 under TF-M |

Where a board's possible roots are not known here, the table lists the pair
with the tier a board of that kind has (AVR: software, or secure element with
ATECC608A; ESP32: secure element through eFuse HMAC; STM32H5 and RP2350:
TrustZone; i.MX 95: SoC enclave). A board that turns out to support another
root gets a new row with the same board number and the other tier.

**The table extends, never renumbers.** A new board takes the next free
number, a new root on a known board a new row; a number or a value once
assigned is never reused or changed, so an endorsement written today stays
valid. Tier 0 (none) never appears: an unattested device sends no evidence.

## 4. The crypto tier (CoRIM endorsement)

The crypto tier is **not a device claim.** A device cannot vouch for where its
own keys live; the tier is endorsed by whoever provisions the model, in a
CoRIM, and the Verifier reads it from there.

### 4.1 The extension

This profile extends CoRIM's `measurement-values-map` at its
`$$measurement-values-map-extension` point (draft-ietf-rats-corim-12 §5.2.1;
non-negative keys are IANA's, so a profile's own key is negative and means
something only under this profile):

```cddl
$$measurement-values-map-extension //= (
  &(tfw-crypto-tier: -1) => tfw-crypto-tier-type
)
tfw-crypto-tier-type = 0..255
```

| Value | Name | Meaning |
|------:|------|---------|
| 0 | none | Unattested. |
| 1 | software | Keys in flash behind lock bits; the device reports `notSecure`. |
| 2 | secure element | Non-exportable key in a secure element: ATECC608A, OPTIGA, ESP32 eFuse HMAC. |
| 3 | TPM 2.0 | A TPM with a manufacturer EK chain. |
| 4 | TrustZone | The TrustZone secure side holds the key: RP2350, STM32H5 under TF-M. |
| 5 | SoC enclave | The SoC's own enclave holds the key: EdgeLock ELE. |

The values mirror trusted-firmware's `tfw_crypto_tier_t` exactly and **extend,
never renumber**: a new category takes the next value. The values name
categories, not a ranking; the Verifier compares a tier for equality with what
policy asks for and never as "at least".

### 4.2 Against go-xkms's root types

`pkg/attestation/dice/roottype.go` has three root types, read from the alias
chain's DiceTcbInfo `vendorInfo` (see [architecture.md](architecture.md#the-root-of-trust-is-hardware-or-software-and-the-chain-says-which)).
They answer a coarser question, where the UDS lives, and map as follows:

| Tier | RootType the chain should declare |
|------|-----------------------------------|
| 0 none | `RootTypeUnreported` |
| 1 software | `RootTypeSoftware` (`notSecure` set) |
| 2 secure element | `RootTypeHardware` |
| 3 TPM 2.0 | `RootTypeHardware` |
| 4 TrustZone | `RootTypeHardware` |
| 5 SoC enclave | `RootTypeHardware` |

The tier refines the root type; it does not replace it. A device whose
endorsed tier is 2 to 5 and whose chain declares a software root, or sets
`notSecure`, contradicts its endorsement, and the Verifier does not affirm its
hardware (§4.4).

### 4.3 The endorsement

The tier is a CoRIM `endorsed-triples` entry (draft-ietf-rats-corim-12 §5.1.6)
whose condition `environment-map` names the model and whose endorsement sets
the tier:

```
[ / endorsed-triple-record /
  { / environment-map /
    0: { / class-map /
         1: "<vendor>",   / vendor: the oemid /
         2: "<model>"     / model: the hwmodel /
       } },
  [ { / measurement-map /
      1: { / measurement-values-map / -1: <tier> } } ]
]
```

`class-map` `vendor` and `model` are text, and `oemid` and `hwmodel` are not,
so they are written as:

- **vendor**: a PEN `oemid` as its decimal digits (`"29377"`), a random
  `oemid` as 32 lower-case hex digits;
- **model**: the `hwmodel` bytes as lower-case hex (`"000c04"`).

The Verifier matches the evidence's (`oemid`, `hwmodel`) to the endorsement by
that rendering, byte for byte. The CoRIM carrying the endorsement names this
profile's OID in its `corim-map` `profile` (key 3, as a tagged OID), which is
what makes key -1 mean the tier.

### 4.4 Reporting

The evidence's (`oemid`, `hwmodel`) is the device's own statement: the alias
key signs whatever the firmware puts there, and the root type of §4.2 is too
coarse to tell the tiers apart (tiers 2 to 5 all read `RootTypeHardware`). So
neither the claim nor the root type establishes that the authenticated device
is of the endorsed model, and the Verifier affirms a tier only when all of
these hold:

1. **An authorized endorsement.** The CoRIM carrying the tier verifies under
   a signer the Verifier is configured to trust for endorsements of that
   (`oemid`, `hwmodel`). A CoRIM from any other signer, or from a signer
   trusted only for other models, is not an endorsement of this model.
2. **A trusted device-to-model binding.** The device is bound to the model by
   something other than its own claims, recorded when it was provisioned and
   anchored the same way the chain is (§5, key identification):
   - the device's provisioning record names the (`oemid`, `hwmodel`) the
     device was provisioned as, or
   - on the DeviceID certificate path, the DeviceID certificate's issuer is a
     model-scoped issuer: a configured DICE root or intermediate the Verifier
     trusts to issue DeviceID certificates only for that (`oemid`,
     `hwmodel`).
3. **The claims agree.** The evidence's (`oemid`, `hwmodel`) equals the
   bound model, byte for byte, and the chain's root type agrees with the
   endorsed tier (§4.2).

go-xkms reports the outcome in EAR, in the trustworthiness vector's
`hardware` claim (draft-ietf-rats-ar4si): affirming when all three hold;
contraindicated when the device is bound to a model and its claims or root
type disagree with it or with that model's endorsed tier; no claim when no
authorized endorsement covers the model or no binding names the device's
model. A device with no binding is never affirmed on the strength of the
model it claims. The endorsed tier itself travels
beside it in the EAR as the appraised tier. Whether a fleet accepts a given
tier is the relying party's policy.

`AppraiseHardware` (`pkg/attestation/dice/crypto_tier.go`) decides the
claim from a verified claims set, the chain's root type, the bound model and
the endorsements the caller holds; it takes each endorsement it is given as
authorized (point 1 is the caller's, made when it verifies the endorsing
CoRIM). An endorsement naming a tier the Verifier does not know is refused
(`ErrUnknownCryptoTier`), as are two endorsements giving the bound model
different tiers (`ErrConflictingTierEndorsement`). `dice.Verify` runs it on
every trusted-firmware claims set, binding the device to the model of
`VerifyOptions.LayerReferences` and reading `VerifyOptions.TierEndorsements`,
and returns the result in `Evidence.Hardware`; `sdk/go` re-exports it
(`DICEAppraiseHardware`, `DICETierEndorsement`, `DICEHardwareAppraisal`).

`results.Issuer.IssueDICE` (`pkg/attestation/results/ear.go`) signs the
EAR of that evidence for a tenant: a JWT of type `eat+jwt`, signed with the
Verifier's results key like a layer result. It follows
draft-ietf-rats-ear-00, with the `eat_profile`
`tag:github.com,2023:veraison/ear`. Its one submodule, `dice`, carries:

- `eat_nonce` and `ueid`: the challenge the evidence answered and the UEID
  it states (type byte included), each as unpadded base64url;
- `ear.status` and `ear.trustworthiness-vector`;
- `go-xkms.crypto-tier`, when an endorsement covered the model: the endorsed
  tier as its §4.1 number (tier 0 is carried, not omitted).

The vector makes three claims and no other, so the operational flags a
caller permits stay its own policy:

| Claim | Value |
|-------|-------|
| `executables` | 3, only approved executables were loaded during boot: every layer matched the model's references. Not 2, which also covers what ran after boot. |
| `instance-identity` | 2 when the `ueid` the leaf states equals the expected one (`VerifyOptions.ExpectedUeid`) under a chain the caller anchored (`Evidence.UeidMatched`), and it means exactly that; omitted when no `ueid` was expected. |
| `hardware` | `Evidence.Hardware`'s. It is present exactly when `go-xkms.crypto-tier` is; one without the other is `results.ErrInvalidResult`, on issue and on verification. |

`ear.verifier-id` names the go-xkms version: the one given with
`results.WithVerifierVersion`, else the go-xkms module's in the program's
build info, as main module or as dependency, never the version of a host
program. Only a trusted-firmware claims set has an EAR: evidence of a
version-1 or version-2 set is `results.ErrNoDICEAppraisal`.

`results.VerifyEAR` checks an EAR under the one of the Verifier's keys its
`kid` names (an EAR without a `kid` is refused), its type, profile, validity
(both `iat` and `exp` are required, and `exp` must be after `iat`) and
verifier id, and compares it with what the relying party expects
(`results.EARExpected`): the issuer and the tenant, both required, and the
nonce it sent, the device's UEID, or both. At least one of the two is
required. The `dice` submodule must be present, and every submodule must
match the nonce and the UEID expected. When the relying party expects a UEID,
every submodule must also affirm `instance-identity`, so an EAR issued
without `VerifyOptions.ExpectedUeid` is refused; when it expects only the
nonce, that claim is not required. Every submodule's status must be its
vector's worst claim and its tier one the Verifier knows. A status other than
the worst claim is refused, a lower one too, which is stricter than the
draft. A layer result (`ar+jwt`) is not an EAR, and an EAR is not a layer
result.

## 5. Profile checklist (RFC 9711 §6.3)

| Item | This profile |
|------|--------------|
| §6.3.1 JSON or CBOR | CBOR only, at every level, including the CoSWID inside `measurements`. |
| §6.3.2 Map and array encoding | Definite-length maps and arrays only. |
| §6.3.3 String encoding | Definite-length strings only. |
| §6.3.4 Preferred serialization | The device sends core deterministic encoding (RFC 8949 §4.2.1): preferred serialization, map keys in bytewise order. The Verifier accepts only that. |
| §6.3.5 CBOR tags | No CWT tag and no UCCS tag (RFC 9781's tag 601 is refused): the carrier's OID identifies the content. |
| §6.3.6 COSE/JOSE protection | None at the token level. The claims set is an unsigned claims set (UCCS) in the DICE alias certificate extension `tcg-dice-UCCS-evidence` (2.23.133.5.4.6, TCG DICE Attestation Architecture r0.23 §6.1.4), and the alias certificate's signature authenticates it and protects its integrity. It is not a COSE_Sign1 CWT. |
| §6.3.7 Algorithms | The alias certificate's: ECDSA P-256 keys, signed with ecdsa-with-SHA256 ([architecture.md](architecture.md#ecdsa-p-256-and-nothing-else)). Measurement digests are SHA-256 (§6). The security-event record's Detached Submodule Digest uses the algorithms `pkg/attestation/securityevent` accepts (SHA-256, SHA-384, SHA-512); the device sends SHA-256. |
| §6.3.8 Detached EAT bundle | Not used. |
| §6.3.9 Key identification | Two keys, with two roles. The **attested key** is the alias certificate's subject public key: the key the claims set describes. The **verification key** is the key of the alias certificate's issuer: its signature over the certificate is what authenticates the UCCS and protects its integrity. On device-attest-01's raw-key path the provisioning record holds the DeviceID public key, the verification key: the two coincide on a self-signed alias, which carries that key, and differ on the two-tier chain, whose alias carries an alias key the DeviceID key certified (`TestVerifyRegisteredDeviceRawKeyAlias`). On the DeviceID certificate path they differ: the alias certificate is signed by the key of the DeviceID certificate the provisioning record holds, which the Verifier checks first (that certificate's subject is the alias's issuer and its key verifies the alias's signature, else `ErrDeviceEndorsementInvalid`; `TestVerifyRegisteredDeviceEndorsedAliasIssuedByTheDeviceID`), so a path to a configured root that leaves it out never anchors the alias (every verified path carries the registered DeviceID certificate), and [alias, DeviceID certificate] must anchor in the configured DICE roots (`TrustAnchors.DICERoots`); with none configured the device is refused (`pkg/acme/challenges/device-attest-01/registry.go`). On both paths the attested key is the one the CSR carries at finalization: on the DeviceID certificate path the alias key, distinct from the DeviceID key, and finalization confirms that the registered DeviceID certificate still issued the alias (`TestVerifyRegisteredDeviceEndorsedDistinctAliasKey`). Under ACME the provisioning record is required on both paths, and the configured roots in addition on the DeviceID certificate path; a Verifier that checks the signature under the subject key on the DeviceID certificate path rejects valid evidence ([architecture.md](architecture.md#anchored-in-the-provisioning-record)). |
| §6.3.10 Endorsement identification | By (`oemid`, `hwmodel`), matched to a CoRIM `class-map` (§4.3); reference values by the same (`oemid`, `hwmodel`), then the CoSWID tag-id within that model (§7). |
| §6.3.11 Freshness | `eat_nonce` (claim 10), one 32-byte byte string, the Verifier's challenge. No array of nonces. |
| §6.3.12 Claims requirements | Listed below. A claim outside the list is refused. |

### Claims

| Claim | Key | Presence | Content |
|-------|----:|----------|---------|
| `eat_nonce` | 10 | required | 32 bytes, the Verifier's challenge. |
| `ueid` | 256 | required | The device's UEID (RFC 9711 §4.2.1). |
| `oemid` | 258 | required | PEN (uint) or random 16-byte bstr (§3). |
| `hwmodel` | 259 | required | 3-byte bstr (§3). |
| `eat_profile` | 265 | required | This profile's OID, untagged (§1). |
| `submods` | 266 | only with a security-event record | One entry, `"a6"`, the record's Detached Submodule Digest (§8). |
| `measurements` | 273 | required | One CoSWID (§6). |

The profile reverses RFC 9711's default of accepting unknown claims: the
claims set is the device's whole statement, minted from a fixed template, and
a claim the Verifier cannot place is refused.

## 6. Measurement format

`measurements` (273, RFC 9711 §4.2.16) carries exactly one entry,
`[258, bstr .cbor concise-swid-tag]` (258 is the CoAP content-format of
`application/swid+cbor`). The CoSWID (RFC 9393) keeps these items and no
others:

| CoSWID item | Key | Value |
|-------------|----:|-------|
| tag-id | 0 | The image's tag-id, equal to the tag-id of the image's reference CoSWID (§7). |
| tag-version | 12 | The reference's tag-version; the Verifier refuses any other (`AppraiseLayers`, `TestEATProfile_TagVersionMustMatchReference`). |
| software-version | 13 | `.102.2` only, required: the image's version, text of 1 to 255 bytes, equal to the software-version of the image's reference CoSWID. RFC 9393 section 2.4 requires the item of a tag that is not a corpus, patch or supplemental tag, and the evidence tag is none of them. |
| software-name | 1 | `"tfw"` |
| entity | 2 | `{entity-name (31): "tfw", role (33): tag-creator (1)}` |
| evidence | 3 | `.102.2`: `{file (17): file-entry / [2* file-entry]}`, one layer a bare file-entry, two or more a list (RFC 9393's one-or-more rule); `.102.1`: `{file (17): [+ file-entry]}` |

go-xkms does not read software-version (13) yet: `producerFields`
(`pkg/attestation/dice/measurements.go`) refuses a CoSWID that holds it, under
either revision, with `ErrMeasurementsShape`. Today a claims set verifies only
without the item.

Under revision 2 (`.102.2`) `file` follows CoSWID's one-or-more rule (RFC
9393 §2.3): an image with one layer, such as a `fw`-only image, carries that
layer as a bare file-entry, and an image with two or more carries a
definite-length array of them; an array of one is refused. Under revision 1
(`.102.1`) `file` is always a definite-length array of one or more, and a
bare file-entry is refused. Each revision so has one encoding of a claims
set (`evidenceFiles`, `pkg/attestation/dice/eat_profile.go`;
`TestEATProfile_EvidenceFilesOneOrMore`, `TestEATProfile_OneProfileOID`).

Each `file-entry` is one layer, in the order of §2's table:

```
{ 7: [1, h'<32-byte digest>'],   / hash: sha-256 (Named Information id 1) /
  24: "<fs-name>" }              / fs-name /
```

`hash` (7) is a `hash-entry` with algorithm 1, sha-256, from the IANA Named
Information Hash Algorithm Registry, and a 32-byte digest. `fs-name` (24) is
one of §2's names, each at most once.

## 7. Appraisal against reference values

The image's reference values are a CoSWID whose `payload` (6) lists the same
files by the same fs-names and digests. It is carried either as a TCG RIM or
inside a CoRIM `corim-map` as a `concise-swid-tag`. The Verifier:

1. takes as candidates only the references authorized for the model the
   device is **bound** to: the (`oemid`, `hwmodel`) its provisioning record
   names (§4.4), never the pair the evidence claims, and only references
   whose signer it trusts for, and which are recorded against, that model,
   the same key §4.3's endorsement uses. The evidence's (`oemid`, `hwmodel`)
   must equal the bound model; a device reporting another model, even one
   whose reference its measurements match, fails appraisal
   (`ErrLayerReferenceNotFound`), and so does a model with no authorized
   reference. A reference for another model is never a candidate, whatever
   its tag-id;
2. among them, finds the one reference CoSWID whose tag-id equals the
   evidence tag-id, and requires its tag-version to equal the evidence's.
   The tag-id is the producer's and selects an image within the model, never
   the model;
3. requires the evidence's fs-names to be exactly the reference's (the layer
   set is a per-image constant, §2);
4. matches each evidence file-entry to the payload file-entry of the same
   fs-name, comparing algorithm and digest; a 32-byte zero digest never
   matches (§2).

`AppraiseModelLayers` (`pkg/attestation/dice/eat_profile.go`) is step 1, over
the bound model's `LayerReference`s, each carrying the (`oemid`, `hwmodel`)
it is authorized for: the caller selects them from the registered device, a
set naming more than one model is refused (`ErrMalformedLayerReference`), and
the evidence must name their model. `AppraiseLayers` is steps 2 to 4;
`Verify` runs both over `VerifyOptions.LayerReferences`, the bound model's
references, and refuses a mismatch; with no references it refuses a
trusted-firmware set (`ErrLayerReferenceNotFound`), never returning it
unappraised (`TestEATProfile_ReferenceScopedToModel`,
`TestEATProfile_DeviceDoesNotSelectItsModel`,
`TestEATProfileReview_AppraisalRequiresAReference`). The SDK exposes the same path:
`DICEVerifyOptions.LayerReferences` of `DICELayerReference` (with
`DICEOEMID` and `DICESoftwareTagFromCoSWID`), and `DICEAppraiseModelLayers`
(`sdk/go`, `TestDICEVerifyAppraisesModelLayersThroughTheSDK`). The option was
a list of bare reference tags before the references were scoped to a model;
a caller migrates by wrapping each tag in a `LayerReference` naming the
model the device is registered as.

**Choice: a CoSWID payload, not CoMID reference-triples.** The evidence is one
CoSWID evidence tag, and the reference is one CoSWID payload tag for the same
image, so the two are matched by model, tag-id and fs-name. This is not what
versions 1 and 2 do: there the Verifier matches no tag-id at all. It compares
the single `app` file's opaque 32-byte digest with the reference registered
for that one device, and the tag-id, tag-version, software-name and entity are
the producer's, checked only for presence and type
([SPEC.md](../SPEC.md) row `acme-issuance`). Restating the
layers as CoMID `reference-triples` would need a second encoding of the same
image, kept in step with the first, and a mapping from fs-names to CoMID
environments, for no gain in what the Verifier can conclude. The crypto tier
is the one thing a CoSWID cannot say, and it is the one thing that goes in a
CoMID (§4).

## 8. The security-event record

The security-event record stays as version 2 defines it
([attestation-evidence/architecture.md](../attestation-evidence/architecture.md#device-security-event-record)):
a Claims-Set under go-xkms's private-use claim key -71765, bound by a Detached
Submodule Digest (RFC 9711 §4.2.18.2) under `submods` (266) entry `"a6"` in
evidence the device signs after the record's last entry, over the Verifier's
nonce. This profile changes nothing in it and only allows claim 266 for it.

No EAT or CoRIM structure holds an event log. EAT's claims describe the
Attester's state at the time of the token, and `measurements` holds what was
measured, not what happened; CoRIM describes reference values and
endorsements, which are known ahead of time, while a tamper record is not. So
the record is go-xkms's own claim until one is registered, and only its
digest rides in the EAT.

## 9. Size

The recommended three-layer layout (`boot`, `fw`, `app`) with the OID profile
and a PEN `oemid` is about 270 to 275 bytes, depending on the UEID's length
and the PEN's:

| Part | Bytes |
|------|------:|
| map header | 1 |
| `eat_nonce` | 35 |
| `ueid` (17-byte UEID) | 21 |
| `eat_profile` | 14 |
| `oemid` (PEN below 65536) | 6 |
| `hwmodel` | 7 |
| `measurements` (16-byte tag-id, three files) | 183 |
| **total** | **267** |

That is over the 255-byte cap trusted-firmware's writer has today (a
`uint8_t` length). This profile does not depend on that cap and sets no
limit of its own; widening the writer is trusted-firmware's change, and an
owner question there. A security-event `submods` entry adds its digest
(about 45 bytes).

## Migration

Versions 1 and 2 stay accepted exactly as the `dice-device-identity` and
`dice-claims-set-v2` rows describe them:

| Version | Claims | `eat_profile` |
|---------|--------|---------------|
| 1 | {10, 256, 273} | none |
| 2 | {10, 256, 265, 266, 273} | `https://github.com/jeremyhahn/trusted-firmware/uccs/2` |
| this profile | {10, 256, 258, 259, 265, 273}, and 266 with a record | `1.3.6.1.4.1.29377.102.2`, or `.102.1` (§1) |

A device declares this profile by sending its OID in `eat_profile`; the
Verifier chooses the rules by that value, and a set with no `eat_profile` is
read as version 1. Nothing changes for a device that keeps sending version 1
or 2.

**This profile is initially outside ACME.** device-attest-01's ceremony
needs more than the alias evidence: at finalize the device sends a possession
request whose claims set is assembled from the alias's
(`AssemblePossessionCSR`), and the server rechecks the application evidence
against the device's registered reference ([SPEC.md](../SPEC.md) row
`acme-issuance`). Both are defined for versions 1 and 2 only: the possession
template (`possessionSet`) admits no claim 258 or 259, and its measurements
parser (`dice.ApplicationEvidence`) admits only the single `app` file, so a
multi-layer or `fw`-only image has no 32 bytes to recheck. Until a later
revision of this document defines this profile's possession template and its
finalize-time reference recheck, device-attest-01 refuses an alias whose
claims set names this profile at the challenge's entry, before any appraisal
of the claims set and whichever registry verifier is configured
(`ErrEATProfileNotAccepted`, `refuseUnacceptedProfile`,
`pkg/acme/challenges/device-attest-01/registry.go`;
`TestDeviceAttestRefusesTheTrustedFirmwareProfileFirst`) rather than validating it and reading it as version 1, and the possession
template refuses a request that carries it
(`TestDeviceAttestRefusesTheTrustedFirmwareProfile`). A device that enrolls
through ACME keeps sending version 1 or 2 until then.

## Open

- **oemid** — a PEN or 16 random bytes (§3): owner question.
- **Tiers by kind** — frdm-mcxn947, mps2-an500, mps2-an505 and nrf54l15-dk
  carry the tier a board of their kind has (§3); trusted-firmware confirms or
  adds rows.
- **Writer cap** — widening trusted-firmware's 255-byte length (§9) is
  trusted-firmware's, and an owner question there.
- **Verifier** — the appraisal of §4.4 ships (`AppraiseHardware`). Still to
  come: the reader that takes the tier endorsement out of a CoRIM verified
  under the endorser trusted for the model, the provisioning record's
  (`oemid`, `hwmodel`) field, and a caller that issues the EAR
  (`IssueDICE`) to a relying party. The reader waits on a format question: the CoRIM library
  go-xkms uses (veraison/corim v1.1.2) drops key -1 from a
  `measurement-values-map` and then refuses the endorsed triple as carrying
  no value, and refuses a `profile` written as a tagged OID (§4.3), so
  `refvalue.VerifySigned` cannot read the endorsement as §4.3 writes it.
