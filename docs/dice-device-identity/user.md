# DICE Device Identity — User

> **Status: NORMATIVE** · Feature: `dice-device-identity` · Repo: `go-xkms` · Last verified: 2026-12-27

## Verifying a device's evidence

```go
import "github.com/jeremyhahn/go-xkms/pkg/attestation/dice"

nonce := newRandomNonce()        // 16+ bytes from crypto/rand
chain := fetchChainFromDevice(nonce)

evidence, err := dice.Verify(chain, &dice.VerifyOptions{
    TrustedRoots:       manufacturerRoots,
    ExpectedNonce:      nonce,
    RequireMeasurement: true,
})
if err != nil {
    return err
}

log.Printf("device %x runs %s %s", evidence.Ueid,
    evidence.TcbInfo.Model, evidence.TcbInfo.Version)
```

The nonce is **required**. It is the only freshness this format has: the device
has no clock, so there is no timestamp it could send that would distinguish a
live answer from a recording. It must be at least 8 bytes; a shorter challenge
is guessable, and evidence echoing one is refused.

The device echoes it in the `eat_nonce` claim (CWT claim key 10) of the CBOR
claims set inside the `tcg-dice-UCCS-evidence` extension of the alias
certificate. There is no other place `Verify` looks: a device that puts the
nonce in `DiceTcbInfo.vendorInfo` is refused.

## Reading what else the device claimed

```go
for key, value := range evidence.Claims.Other {
    fmt.Printf("CWT claim %d: %x\n", key, value) // raw CBOR
}
```

A CWT claims set is an open registry, so a conforming attester may carry claims
this verifier does not model. They are kept rather than refused or dropped, as
the raw CBOR items they arrived as, so you can see everything the device said.
`evidence.Claims.Nonce` is the challenge that was matched.

## Accepting a software-only tier

By default `Verify` refuses a device reporting any of the four operational
states. A fleet that includes devices without a hardware root of trust has to
say so explicitly:

```go
evidence, err := dice.Verify(chain, &dice.VerifyOptions{
    TrustedRoots:   manufacturerRoots,
    ExpectedNonce:  nonce,
    PermittedFlags: dice.OperationalFlags{NotSecure: true},
})
```

Permitting one state does not permit another — a device that reports
`notSecure` *and* `debug` is still refused. `evidence.Flags` reports what the
device actually claimed, so the caller can record the tier it admitted.

## Reading the root of trust

`evidence.RootType` says where the device keeps its Unique Device Secret, as
its chain declares it in DiceTcbInfo:

```go
switch evidence.RootType {
case dice.RootTypeHardware: // UDS in a secure element; notSecure is clear
case dice.RootTypeSoftware: // UDS in device storage; notSecure is set
case dice.RootTypeUnreported: // the chain declares neither
}
```

The same value reaches you as `attestation.Result.RootType` from the
attestation verifier, as `VerifiedAttestation.RootType` from ACME
device-attest-01, and as `xkms.DICERootType` through `sdk/go`. A software root
is refused unless you permit `NotSecure` (above), whichever certificate in the
chain declared it. Only authenticated certificates are read: with
`TrustedRoots` set, every certificate you pass must be on the verified path;
without it, the root type is `RootTypeUnreported`.

A device declares its root by putting one of these in its DiceTcbInfo
`vendorInfo`, with `notSecure` to match:

```go
vendorInfo, err := dice.RootTypeVendorInfo(dice.RootTypeSoftware)
info := &dice.TcbInfo{
    VendorInfo: vendorInfo,
    Flags:      &dice.OperationalFlags{NotSecure: true},
    // ...
}
```

## Pinning a specific device

```go
opts := &dice.VerifyOptions{
    TrustedRoots:  manufacturerRoots,
    ExpectedNonce: nonce,
    ExpectedUeid:  enrolledDeviceID,
}
```

Without `ExpectedUeid` a successful verification means "a device from this
manufacturer", not "the device I enrolled".

A device states its identifier in one of two places: the `tcg-dice-Ueid`
extension, or the `ueid` claim (CWT claim key 256) of its UCCS evidence. A
constrained device that mints a fixed-template alias certificate carries only
the claim. `Verify`
reads either, and so does `dice.DeviceUeid` when you need the identifier from a
certificate yourself:

```go
id, err := dice.DeviceUeid(leaf) // extension or claim 256
```

Prefer it to `dice.UeidFromCertificate`, which reads only the extension. Set
`RequireUeid` to refuse a leaf that states neither.

## Reading what a device measured

```go
info, err := dice.TcbInfoFromCertificate(leaf)
for _, fwid := range info.FWIDs {
    fmt.Printf("%s: %x\n", fwid.HashAlg, fwid.Digest)
}
if info.Layer != nil {
    fmt.Printf("measured at DICE layer %d\n", *info.Layer)
}
```

`Layer`, `Index` and `SVN` are pointers: `nil` means the device did not report
the field, and `0` is a real value it did report. Layer 0 is the DICE core.

## Holding a device to its application

An alias certificate's measurements claim (CWT claim key 273) carries the
application evidence: one opaque 32-byte string, the sha-256 of the
application the device runs. Register those 32 bytes and the verifier holds
the device to them:

```go
opts := &xkms.DICEVerifyOptions{
    TrustedRoots:         manufacturerRoots,
    ExpectedNonce:        nonce,
    ApplicationReference: registeredDigest, // 32 bytes
}
result, err := xkms.DICEVerify(chain, opts)
if errors.Is(err, xkms.ErrDICEApplicationEvidenceMismatch) {
    // the device runs something other than the registered application
}
```

Over ACME `device-attest-01`, set `ACMEProvisionedDevice.ApplicationReference`
in the device registry instead. It is checked at the challenge and again at
finalization, so a reference changed in between refuses the order.

A nil reference checks nothing. `DICEApplicationEvidence` reads the 32 bytes
out of a measurements claim yourself, and `DICEVerifyApplicationReference`
re-checks a claims set against a reference without verifying the chain again.

## Common refusals

| Error | What happened |
|-------|---------------|
| `ErrNonceRequired` | No nonce was issued. Freshness cannot be established afterwards. |
| `ErrNonceMismatch` | The device echoed a different nonce. Possibly a replay. |
| `ErrUccsEvidenceNotFound` | The leaf carries no `tcg-dice-UCCS-evidence`, so there is no challenge to read. A nonce in `DiceTcbInfo.vendorInfo` is not a fallback. |
| `ErrNonceClaimMissing` | The claims set is readable but carries no `eat_nonce` claim: the device answered without the challenge. |
| `ErrNonceClaimLength` | The echoed nonce is shorter than 8 bytes, so it establishes no freshness. |
| `ErrMalformedClaimsSet` / `ErrDuplicateClaim` | The claims set is not one this verifier can read in full — a duplicate claim key, an indefinite-length or tagged encoding, trailing bytes. |
| `ErrUnsupportedKeyType` | A device certificate carries something other than ECDSA P-256. The hardware holds P-256 only. |
| `ErrOperationalStateNotPermitted` | The device declared a state you did not permit. The message names which. A software root on any certificate of the verified path counts as `notSecure`. |
| `ErrUnknownTcbInfoField` / `ErrUnknownOperationalFlag` | The device sent something this verifier cannot read. Refused rather than ignored — an unread claim is not a claim you can rely on. |
| `ErrUeidMismatch` | The device is not the one `ExpectedUeid` names. |
| `ErrUeidNotFound` | `RequireUeid` or `ExpectedUeid` was set and the leaf states no identifier in either place. |
| `ErrUeidConflict` | The leaf states its identifier in the extension and in claim 256, and the two differ. Neither is chosen. |
| `ErrChainVerificationFailed` | The chain does not reach a configured trust anchor. |
| `ErrNoMeasurement` | `RequireMeasurement` was set and the leaf carried no FWID — or the `dice-idevid` profile was asked to issue against evidence that measures nothing. |
| `ErrCriticalEvidenceUnreadable` | A certificate in the chain marks DICE evidence critical that this verifier cannot decode. Anchoring tells `crypto/x509` those extensions were handled, so it only says that about extensions it actually read. |
| `ErrUnsupportedSignatureAlgorithm` | A certificate a device key signed is not ECDSA-SHA256. With `RequireDeviceSignedLeaf` that includes the leaf, whose issuer is the device even when its certificate is not in the chain. |
| `ErrApplicationEvidenceMismatch` | `ApplicationReference` was set and the leaf's measurements claim carries other application evidence, or no measurements claim at all. |
| `ErrInvalidApplicationReference` | `ApplicationReference` is set but is not 32 bytes: a configuration error, not the device's. |
| `ErrMeasurementsShape` | The measurements claim is not the application evidence shape: one `[258, CoSWID]` entry whose one file `"app"` carries a sha-256 digest. |

Over ACME `device-attest-01`, the device registry adds its own refusals, all
joined under `deviceattest01.ErrDeviceNotAuthorized` and answered as
`unauthorized`:

| Error | What happened |
|-------|---------------|
| `ErrNoDeviceResolver` | The server has no device registry. A stock `xkmsd` has none. |
| `ErrDeviceNotProvisioned` | The registry holds no record for the device's UEID. |
| `ErrProvisioningRecordInvalid` | The record sets neither or both fields, or holds a key that is not P-256 or a certificate that does not parse, or a reference that is not 32 bytes. |
| `ErrApplicationEvidenceMismatch` | The alias certificate's measurements claim does not carry the record's `ApplicationReference`, at the challenge or at finalization. |
| `ErrAttestedKeyMismatch` | The alias certificate's key is neither the provisioned DeviceID key nor an ECDSA P-256 key that DeviceID key signed the alias for, or the record was re-keyed before finalization. |
| `ErrAliasSignatureInvalid` | The alias certificate does not verify under the provisioned DeviceID key (alone for an alias carrying that key; joined with `ErrAttestedKeyMismatch` for an alias carrying another). |
| `ErrDeviceEndorsementInvalid` | The provisioned DeviceID certificate names another UEID, or does not chain the alias to `DICERoots`. |

`sdk/go/acme` re-exports the four a registry implementer or caller branches
on: `ACMEErrDeviceNotAuthorized`, `ACMEErrDeviceNotProvisioned`,
`ACMEErrNoDeviceResolver` and `ACMEErrProvisioningRecordInvalid`, beside `ACMEDeviceResolver` and
`ACMEProvisionedDevice`.

Every one of the `dice` errors above is reachable from `sdk/go` as `ErrDICE<Name>` — for example
`xkms.ErrDICENonceMismatch` — so a consumer that cannot import `pkg/` can still
use `errors.Is`.

## Enrolling a device over ACME

`device-attest-01` with the `dice` format is two steps, and both are required:

```go
// At the challenge: the device's evidence, verified and kept. payload is the
// body the client POSTed to the challenge URL, {"attObj": base64url(CBOR)};
// nothing is fetched from the device. verifier is the server's trust policy:
// a deviceattest01.TrustAnchorVerifier whose TrustAnchors.Devices is your
// device registry.
verified, err := deviceattest01.VerifyAttestation(ctx, verifier, payload, keyAuthorization)

// At finalization: the key the CA is about to certify, one read of the
// registry, the device's possession request, and the registration again.
if err := verified.BindCSRKey(csr); err != nil {
    return err            // badCSR: the CSR is not for the alias certificate's key
}
record, err := verified.RegistrySnapshot(ctx, verifier)
if err != nil {
    return err            // unauthorized: the device is no longer registered
}
reference, err := verified.ApplicationReferenceIn(ctx, verifier, record)
if err != nil {
    return err            // badCSR: no application reference is registered
}
if err := verified.VerifyPossessionCSR(csr, order.Identifiers, reference); err != nil {
    return err            // badCSR: not the device's request for this order
}
if err := verified.ConfirmRegistration(ctx, verifier, record); err != nil {
    return err            // unauthorized: the device was withdrawn or re-keyed
}
```

The `dice` CSR is the device's **possession request**: a fixed template the
device signs with its alias key. It carries its alias certificate's claims set
(ueid and measurements, and in a version-2 set eat_profile and submods; nothing
else) with the nonce set to
`b = deviceattest01.DICENonce(keyAuthorization)`, and names the device by
`hex(ueid)` as a `permanent-identifier`. A device whose key sits behind a Go
`crypto.Signer` produces it in one call:

```go
claims, err := dice.UccsFromCertificate(aliasCert)
der, err := deviceattest01.SignPossessionCSR(signer, claims,
    deviceattest01.DICENonce(keyAuthorization))
```

A device that signs only raw digests gets the bytes to sign from
`BuildPossessionCRI(pub, claims, b)` and hands its DER signature back to
`AssemblePossessionCSR(cri, signature)`. `acmeclient.DeviceAttest` does this for
an `AttestedKey` whose `Format` is `deviceattest01.FormatDICE`.

| Finalize refusal (`badCSR`) | What happened |
|-----------------------------|---------------|
| `ErrPossessionCSRMalformed` | The request is not exactly what the template writes: an ordinary CSR, a subject, an extra extension, attribute or claim, a non-critical extension, a claims set without its ueid or measurements, an identifier that is not the claims set's ueid, another curve. |
| `ErrPossessionMeasurementsShape` | The measurements claim (273) is not the required shape: not one `[258, CoSWID]` entry, not one file `"app"` with a sha-256 32-byte hash, a required CoSWID field (tag-id, tag-version, software-name, tag-creator entity) missing or of the wrong CBOR type, another field, or not core deterministic CBOR. Their values are the producer's and are not compared. Also `ErrPossessionCSRMalformed`. |
| `ErrPossessionSignatureInvalid` | The signature does not verify under the request's key. |
| `ErrPossessionKeyMismatch` | The request is for a key other than the one the device attested. |
| `ErrPossessionNonceMismatch` | The request was signed for another order's challenge. |
| `ErrPossessionIdentifierMismatch` | The order names something besides this one device: a DNS name, or a second device. |
| `ErrPossessionClaimsMismatch` | The request's eat_profile or submods are not the alias certificate's, or only one of the two carries them. |
| `ErrPossessionApplicationEvidenceMismatch` | The request's application evidence is not the device's registered `ApplicationReference`, or none is registered. |

### Provisioning the device registry

A DICE alias certificate is signed by the device's own DeviceID key, which is
the key it carries or the key that certified it, so the server accepts it only
for a device you provisioned. Implement `deviceattest01.DeviceResolver`
over wherever you record provisioning, and pass it as `TrustAnchors.Devices`:

```go
type registry struct{ devices map[string]*deviceattest01.ProvisionedDevice }

func (r *registry) ResolveDevice(ctx context.Context, ueid string) (*deviceattest01.ProvisionedDevice, error) {
    device, ok := r.devices[ueid]
    if !ok {
        return nil, deviceattest01.ErrDeviceNotProvisioned
    }
    return device, nil
}

verifier, err := deviceattest01.NewTrustAnchorVerifier(deviceattest01.TrustAnchors{
    DICERoots: roots,     // only needed for records that hold a DeviceID certificate
    Devices:   &registry{devices: provisioned},
})
```

- Key the record by the device's UEID as 34 lowercase hex digits: `01`
  followed by its 16-byte DeviceID, e.g. `01a1b2c3d4e5f60718293a4b5c6d7e8f90`.
- Set **one** of two anchor fields: `DeviceIDKey`, the DER
  SubjectPublicKeyInfo of the device's P-256 DeviceID key, when the DeviceID
  key signs the alias certificate, whether the alias carries the DeviceID key
  itself or an alias key of its own (the two-tier chain: no DeviceID
  certificate needs registering or sending); or `DeviceIDCertificate`, the DER
  DeviceID certificate issued at provisioning, when that certificate signs the
  alias and chains to `DICERoots`.
- Set `ApplicationReference` as well, the 32-byte reference of the device's
  registered application, on either path. The challenge passes without it,
  but finalization refuses the order (`badCSR`): the possession request's
  application evidence must equal the registered reference
  ([SPEC](../SPEC.md), acme-issuance).
- The certificate request at finalization is for the alias certificate's key:
  the DeviceID key on a self-signed alias, the alias key on the two-tier
  chain. A request for any other key is refused.
- Return an error wrapping `ErrDeviceNotProvisioned` for an unknown UEID, and
  any other error when the lookup itself fails. Both refuse the device.

A server with no registry refuses every DICE device as `unauthorized`. That
includes a stock `xkmsd`, which has nowhere to take a registry from: DICE
enrollment runs in an embedder that supplies one.


The one-shot `deviceattest01.Verify` refuses the `dice` format with
`ErrKeyBindingRequired`. That is deliberate: the nonce says the device answered
your challenge, and nothing about which key the certificate will be for — the
CSR does not exist yet. Persist the `VerifiedAttestation` (its `LeafDER` is the
device's own bytes) between the two requests and bind before issuing.
