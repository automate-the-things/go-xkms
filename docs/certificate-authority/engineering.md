# Certificate Authority — Engineering Contract

> **Status: NORMATIVE** · Feature: `certificate-authority` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/ca`

`TrustedCA` (`interface.go:107`) embeds `crypto.Signer` plus fifteen
sub-interfaces. Method sets, verbatim from `interface.go`:

**`CALifecycle`** — `Init(ctx) error`, `Load(ctx) error`, `IsInitialized() bool`.
`Init` self-signs for a root CA, or produces a CSR then the intermediate
certificate for an intermediate. Returns `ErrAlreadyInitialized` if already
initialized, `ErrInvalidConfig` on bad config. Thread-safe, but call once at
startup.

**`CAIssuer`** — `SignCSR(ctx, csrPEM []byte, opts *SignOptions) (*x509.Certificate, error)`,
`ReserveSerial(ctx) (*big.Int, error)`,
`CreateCSR(ctx, request *CertificateRequest) ([]byte, error)`,
`IssueCertificate(ctx, request *CertificateRequest) (*IssuedCertificate, error)`,
`IssueCertificateForKey(ctx, request, publicKey crypto.PublicKey) (*IssuedCertificate, error)`,
`IssueCertificateWithProfile(ctx, request, profile string) (*IssuedCertificate, error)`.
`ReserveSerial` records a serial before anything is signed with it, for a
`SignCSR` call that names it in `SignOptions.Serial`. `IssueCertificateForKey`
certifies a key the caller holds: the caller vouches for it, and the result
carries no private key.

**`CATrustChain`** — `CACertificate()`, `CABundle()`,
`CABundleFiltered(storeType types.StoreType, keyAlgorithm x509.PublicKeyAlgorithm)`,
`Verify(cert, xsigner ...crypto.Signer) ([][]*x509.Certificate, error)`,
`TrustedRoot()`, `TrustedIntermediate()`, `RootCertificate(childCert)`,
`ParseBundle(bundle)`.

**`CARevoker`** — `Revoke(ctx, serial *big.Int, reason int) error`,
`RevokeCert(ctx, cert, opts RevokeOptions) error`, `GenerateCRL(ctx) ([]byte, error)`,
`CRL(ctx) ([]byte, error)`, `IsRevoked(serial *big.Int) (bool, error)`.
The RFC 5280 reason codes for `reason` and `RevokeOptions` are exported from
`sdk/go` as `CARevocationReasonUnspecified`, `…KeyCompromise`, `…CACompromise`,
`…AffiliationChanged`, `…Superseded` (4), `…CessationOfOperation`,
`…CertificateHold`, `…RemoveFromCRL`, `…PrivilegeWithdrawn`, `…AACompromise`.
`RevokeCert`'s `RevokeOptions.DeleteKeys` deletes exactly the key the CA
generated or resolved at issuance, resolved from the `issued-keys/` record
(see "Issued-key persistence" under Persistence) rather than reconstructed
from the certificate; a CSR-signed certificate — one whose key the CA never
held — is a no-op, not a failure (go-xkms#751).
`GenerateCRL` always signs a new CRL (the explicit force-refresh verb,
`POST /ca/crl`); `CRL` returns the persisted DER, regenerating first only
when none exists or the published `NextUpdate` has passed (`GET /ca/crl`).
See "CRL persistence" under Persistence.

**`CATLSConfig`** — `TLSCertificate(ctx, attrs)`, `TLSConfig(ctx, attrs)`,
`ServerTLSConfig(ctx, attrs, requireClientCert bool)`,
`ClientTLSConfig(ctx, attrs, serverName string)`, `TLSBundle(ctx, attrs)`,
`TLSBundleWithCrossSigner(ctx, attrs, xsigner)`,
`TLSConfigWithXSigner(ctx, attrs, xsigner)`.

**`CATrustPools`** — `TrustedRootCertPool(cert)`,
`TrustedIntermediateCertPool(cert)`, `CABundleCertPool()`, `OSTrustStore()`,
and the `…WithXSigner` variants.

**`CAStores`** — `KeyStore() xkms.Backend`, `CertStore() certstore.CertStore`.

**`CAIdentityInfo`** — `Config() *Identity`, `Identity() string`,
`IssuingIdentity() Identity`, `CAKeyAttributes(storeType)`,
`DefaultKeyAlgorithm()`, `DefaultSignatureAlgorithm()`, `DefaultValidityPeriod()`,
`Hash() crypto.Hash`, `IsAutoImportingIssuerCAs() bool`.

**`CASigningIdentity`** — `Signer(ctx)`, `PrivateKey(ctx, attrs)`,
`PubKey(ctx, attrs)`, `SignedBlob(ctx, data)`,
`CASigner(ctx, storeType, algo)`.

**`CACertificateAccessor`** — `Exists(ctx, cn, algo)`, `Certificate(ctx, attrs)`,
`CertificatePEM(ctx, cn)`, `ImportCertificate(ctx, cert)`,
`ImportCertificatePEM(ctx, cn, pemBytes)`, `PEM(ctx, attrs)`.

**`CAObjectStore`** — `Blob(key)`, `ImportBlob(key, data)`.

**`CAChainImporter`** — `ImportDistributionCRLs(cert)`,
`ImportIssuingCAs(ctx, cert)`,
`ImportIssuingCAsInto(ctx, cert, store)`. This is the AIA walk.
Both methods fetch through `fetchPKIObject` (`pkg/ca/pki_fetch.go:112`)
under fixed limits: http and https only, destinations `pkg/netguard.ReservedAddr`
does not refuse only (checked at dial time, after DNS resolution, by the
`pkg/netguard.GuardedTransport` dialer both this client and the ACME
challenge-validation client build on — see
[`../acme-issuance/engineering.md`](../acme-issuance/engineering.md)), at
most 3 redirects, a 30-second timeout, and a body cap of 64 KiB for a
certificate or 32 MiB for a CRL (`pki_fetch.go:31-49`). `ImportIssuingCAs`
also requires each fetched issuer to verify the child's signature and stops
a walk that repeats a certificate or climbs more than 5 issuers
(`trust_chain_extensions.go:308-353`). None of the limits is configurable.

`ImportIssuingCAsInto(ctx, cert, store)` runs the same walk, under the same
limits and refusals, but looks for and stores each issuer only in `store`, a
`certstore.CertStore` the caller owns (`trust_chain_extensions.go:292`). It
never reads or writes the CA's shared certificate or key stores, which every
tenant shares and which are keyed by common name: importing a tenant's
issuers there would let one tenant claim a common name and block another
tenant's issuer of that name (go-quicbaas#1993). A nil `store` returns
`ErrTargetCertStoreRequired`; there is no fallback to the shared stores.
`ImportIssuingCAs` stays for system-scope callers. Both share one walk,
`importIssuingCAs`, parameterised by an `issuerSink` (lookup and store).

**`CACrossSigner`** — `ImportXSignedCertificate(issuerCN, cert)`,
`XSignedCertificate(issuerCN, attrs)`, `XSignedRootCertificate(issuerCN, cert)`,
`XSignedIntermediateCertificates(issuerCN, cert)`,
`CrossSignedPEM(attrs)`.

**`CAAttestation`** — `ImportAttestation(ctx, akAttrs, blobType, data)`,
`ImportAttestationKeyCertificate(ctx, attrs, akDER)`,
`ImportAttestationEventLog(ctx, akAttrs, eventLog)`,
`ImportAttestationPCRs(ctx, akAttrs, pcrs)`,
`ImportAttestationQuote(ctx, akAttrs, quote)`,
`ImportLocalAttestation(ctx, akAttrs, quote *tpm2.Quote)`,
`VerifyAttestationQuote(akAttrs, quote)`,
`VerifyAttestationEventLog(akAttrs, eventLog)`,
`VerifyAttestationPCRs(akAttrs, pcrs)`.

**`CATCGEnrollment`** —
`VerifyTCG_CSR_IDevIDBytes(packedCSR []byte, sigAlg x509.SignatureAlgorithm) (blob, secret, plain []byte, err error)`.
The `TPM2_MakeCredential` challenge is built in software
(`tpm2.NewCredentialChallenge`, `tpm2.ActivationKeyName`); this method does
not call `ca.getTPM()` and does not require `SetTPM` to have been
called (go-xkms#798) -- `EnrollDevice` still
does: it returns `ErrTPMNotConfigured` without one.

**TCG DevID certificate conformance** (`tcg.go`, `tcg_oids.go`,
`tcg_devid_name.go`, `san.go`) — the IDevID and IAK certificates
`SignTCGCSRIDevID` issues conform to TCG *TPM 2.0 Keys for Device Identity and
Attestation* v1.00 r12 §8.1 and §8.2:

- `TCGDeviceIdentityFromEKCertificate(ekCert, manufacturerOverride)` and
  `TCGDeviceIdentityFromEKPublicKey(ekPubDER)` derive the §8.1 pair. The
  hwSerialNum is `<TCG TPM manufacturer code>:<EK AKI>:<EK cert serial>`, the
  two binary components rendered as lowercase hexadecimal; the
  identifierValue is `hex(SHA-256(EK certificate DER))`. Without an EK
  certificate both are SHA-256 digests of the DER SubjectPublicKeyInfo, the
  identifier over `"EkPubkey" || key`.
- `TCGTPMManufacturer(ekCert)` reads tcg-at-tpmManufacturer (2.23.133.2.1)
  from the subject, the subjectDirectoryAttributes extension, or a
  directoryName inside subjectAltName, in that order.
  `TCGTPMManufacturerFromCSR(csr)` searches a certificate request the same way.
- `ValidateTCGTPMManufacturer(code)` accepts only the form the attribute
  carries and the tpm2 package reports in `PropertiesFixed.ManufacturerCode`:
  `id:` and eight uppercase hexadecimal digits (`id:49465800` is Infineon).
  Anything else is `ErrTCGInvalidManufacturerCode`.
- `IssueEKCertificate` records `CertificateRequest.TPMManufacturer` as
  tcg-at-tpmManufacturer inside a subjectAltName directoryName, the placement
  the TCG EK Credential Profile uses and `TCGTPMManufacturer` reads, so a
  TPM endorsed here can later enroll an IDevID with no manufacturer override.
  It takes the token `CompleteEKActivation` returned for a challenge from
  `BeginEKActivation`, refuses a request without the TPM identity or the TPM
  specification (`ErrTCGEKTPMIdentityRequired`,
  `ErrTCGEKTPMSpecificationRequired`), and is signed by the TPM endorsement
  intermediate (`ErrEndorsementIssuerNotConfigured` without one).
  `TCGTPMManufacturerSubjectAltName(subject, code)` builds the same extension
  for a certificate request.
- `BuildSubjectAltName(subject, dns, email, ip, uri, others, directoryNames)`
  is the only GeneralNames encoder in go-xkms. `CertificateSpec.OtherNames`
  and `CertificateSpec.DirectoryNames` route through it; crypto/x509 has
  neither and skips its own subjectAltName once one is supplied, so the
  standard names are encoded here too.
- `OtherName`, `MarshalHardwareModuleName`, `MarshalPermanentIdentifier`,
  `ParseHardwareModuleNameExtension`, `ParsePermanentIdentifierExtension`,
  and the OIDs `OIDTCGHwTypeTPM2` (2.23.133.1.2) and
  `OIDTCGOnEKPermIdSha256` (2.23.133.12.1).

**AK certificates by credential activation** (`tcg_ak_activation.go`) —
`BeginAKActivation(ctx, request, akPublicArea, ekCertChain)`
verifies the EK certificate and returns a challenge only the TPM holding both
that EK and the AK can answer; `CompleteAKActivation(ctx, activationID,
activatedSecret, tenantID)` issues the certificate for the right answer. The
EK certificate decides which of two kinds of AK certificate this is:

- **A platform TPM's EK certificate** is verified against the TPM
  manufacturers' anchors (`verifyEKCertificateChain`). The AK certificate has
  the subject of the request and no virtual TPM policy.
- **A virtual TPM's EK certificate**, one with the policy
  1.3.6.1.4.1.29377.101.30 (`evidence.OIDVirtualTPMPolicy`), is verified by
  `verifyVirtualEKCertificate` against this CA's endorsement intermediate
  alone, never against the manufacturers' anchors, and with none of the
  request's intermediates. Its subject must be the one `VTPMEKIssuer` writes,
  the CA must hold a record of issuing that serial for the request's tenant,
  and it must not be revoked; it is looked up again at completion. A refusal
  is `ErrTCGEKCertUntrusted`, or `ErrCertificateRevoked` for a revoked one. A
  request without a tenant, a certificate without a record, and a tenant or a
  revocation that cannot be read are refused.
- **The request is copied.** `BeginAKActivation` keeps its own copy of the
  names, extensions and issuer certificate of the request, so a caller may
  reuse its buffers. The `Signer` and the key attributes stay the caller's.
- The AK certificate of a virtual TPM carries the virtual TPM policy beside
  the two TCG residency policies. Its common name is `ak-` and the common name
  of the EK certificate, so it names the VM and the host; the subject and
  subjectAltName of the request are not used. The signed certificate is
  checked for the policy before it is stored:
  `ErrVTPMAKVirtualPolicyMissing`. The profile's own `ValidateTemplate`, when
  it has one, still judges the template.
- **One name, one tenant.** Certificates are stored under their common name,
  which does not name the tenant. An AK certificate of either kind does not
  replace the stored certificate of another tenant
  (`ErrCertificateAlreadyExists`); it does replace one of its own tenant.
- **The virtual TPM policy is reserved.** Only `VTPMEKIssuer` and the AK
  activation of a virtual TPM's EK write it. `Issuer.Template` refuses it from
  any other request, extension or profile, and `Issuer.Sign` from any template
  a caller built, with `ErrInvalidCertificate`; a certificatePolicies
  extension that does not parse is refused too.
- Every other path refuses a virtual TPM: `EnrollDevice` its EK certificate,
  `IssueLAKCertificate` its AK certificate, the attested-caller gate its
  AK certificate ([attested-peer](../attested-peer/engineering.md)), and
  `AppraiseHost` and `AppraiseContainer` its AK certificate as a host's. Only
  the vTPM appraisal, which also requires the host's binding quote, accepts
  one.

Tests: `pkg/ca/tcg_vtpm_ak_test.go`, `pkg/ca/tcg_vtpm_ak_host_test.go`,
`pkg/ca/tcg_virtual_policy_test.go`, and the whole path with two software TPMs
in `pkg/attestation/vtpmappraisal/issued_certificates_simulator_test.go`.

**Local Attestation Key (LAK) certificates** (`tcg_lak.go`) — go-xkms#715.
TCG DevID v1 r12/v1.10 r9 §8 requires the IAK certificate's Subject to be a
unique X.500 DN; WebAuthn Level 2 §8.3.1 requires the "tpm" attestation
statement's AIK certificate Subject to be empty, and go-webauthn enforces
this literally (`aikCert.Subject.String() != ""`). Rather than compromise
either spec, `IssueLAKCertificate(ctx, request, evidence)` issues a *second*
attestation key certificate, over a Local Attestation Key the device creates
separately (`pkg/tpm2.(*TPM2).CreateLAK`) and the IAK certifies via
`TPM2_Certify`, per TCG "TPM 2.0 Keys for Device Identity and Attestation"
v1.10 r9 §5.3/§6.3 ("Owner Creation of a LAK Certificate based on an IAK
Certificate"). The IAK's own certificate is unchanged.

- `LAKCertificationEvidence` carries the TPM2_Certify evidence: `CertifyInfo`,
  `Signature` (the ordinary X.509-form signature, not a marshalled
  `TPMT_SIGNATURE`), `SignatureAlgorithm`, the device's `IAKCertificate`,
  `LAKPublicArea` and the `Nonce` the evidence must echo.
- Before issuing, `IssueLAKCertificate` verifies (a) `evidence.IAKCertificate`
  chains to the certificate about to sign the LAK — `resolveTCGSigner`'s
  `signingCert`, this CA's own issuing certificate or the tenant's issuer
  certificate in multi-tenant mode — and is within its validity period
  (`verifyIAKTrustedForLAK`; revocation is deliberately not checked here, the
  same as every other TCG issuance path in this file) and is not a virtual
  TPM's (`ErrTCGIAKUntrusted`: a LAK certificate carries no virtual TPM
  policy, so the key would pass for a platform TPM's); each of these is read
  from the certificate's signed encoding (`Raw`), and (b) the
  TPM2_Certify evidence itself via `tpm2.VerifyCertifyByCertificate`, which
  requires the IAK certificate to carry `tcg-kp-AIKCertificate`
  (2.23.133.8.3), the signature over `CertifyInfo` to verify under the IAK's
  certified public key, `TPM_GENERATED_VALUE`, a Certify (not Quote)
  attestation, and a certified Name matching `LAKPublicArea`.
- The issued certificate follows `ca.NewTCGLocalAttestationKeyProfile`
  (`profiles.go`): an empty Subject; `CertificateSpec.DirectoryNames` carries
  a critical subjectAltName directoryName with `request.TPMManufacturer`,
  `TPMModel` and `TPMFirmwareVersion` under tcg-at-tpmManufacturer/tpmModel/
  tpmVersion (criticality follows automatically from the empty Subject —
  `BuildSubjectAltName`); Extended Key Usage is `tcg-kp-AIKCertificate` alone,
  deliberately without the TLS ClientAuth/ServerAuth purposes or the
  tcg-cap-verifiedTPM\* certificate policies the IAK/AK profiles carry — this
  is not a TCG DevID credential and asserts no purpose it does not have; Basic
  Constraints CA:false.
- A certificate with no Subject has no Common Name, so it cannot be stored the
  way every other certificate in this package is. `certstore.CertificateKey`
  keys it by its SPKI SHA-256 thumbprint instead (`qrdbsdk.ComputeSPKIThumbprint`
  — qrdb's own canonical mTLS binding identifier, applied here rather than
  reimplemented); `compositeCertStore.StoreCertificate`/`StoreCertificateChain`
  apply this uniformly, not only to the LAK.
- `pkg/tpm2` supplies the device-side half: `CreateLAK` builds the LAK as a
  Restricted, Sign-only child of the Platform SRK (not an Endorsement-hierarchy
  primary like the IAK/IDevID); `CertifyLAK` produces the IAK-over-LAK
  TPM2_Certify evidence this method verifies; `CertifyKeyWithLAK` is what
  xkey's TPM-backed WebAuthn/FIDO2 authenticator then uses to certify each
  credential key under the LAK, never the IAK. See
  [`../tpm2/engineering.md`](../tpm2/engineering.md) for the TPM-side
  invariants.

Constructors are `pkg/ca/constructors.go`; configuration types are
`pkg/ca/config.go` (`Identity`, and the CA config it hangs off).

### Canonical issuance — the `Issuer` seam (`pkg/ca/issuance.go`)

Every X.509 certificate go-xkms signs goes through one seam.
`Issuer.Sign` (`issuance.go:385`) holds the only `x509.CreateCertificate`
call in `pkg/ca` (`issuance.go:420`); `Issue` (`issuance.go:340`) is
`Template` + `Sign` + parse.

- `Issuer` (`issuance.go:48`) is who signs: `Signer`, `Certificate` (nil means
  self-signed — a root, including a per-tenant root) and `Identity` (the
  CRL/OCSP/AIA endpoints; nil means none).
- `CertificateSpec` (`issuance.go:83`) is what the caller owns: serial,
  subject (`Subject` or `RawSubject`), validity, `PublicKey` (nil certifies the
  issuer's own key), `SignatureAlgorithm`, the names (`DNSNames`,
  `EmailAddresses`, `IPAddresses`, `URIs`, `SANS`, `OtherNames`,
  `DirectoryNames`), `ExtraExtensions`, `NameConstraints`, the originating
  `Request`, and the required `Profile`. It has no key-usage, EKU or
  basic-constraints fields on purpose (`issuance.go:79-82`): those belong to
  the profile, applied by `profile.Apply` inside `Template`
  (`issuance.go:501`). A spec with no profile is refused
  (`issuance.go:195`).
- ACME issuance calls `SignCSR` with a linter for the precertificate
  (`pkg/acme/issuance/issuance.go:129`) and again for the final certificate,
  under one reserved serial and one notBefore. Hybrid issuance builds an
  `Issuer` over the classical key (`pkg/ca/hybrid.go:174`) and signs twice
  (`hybrid.go:178`, `:205`).
- Regression guard: `testutil.PolicyFingerprint`
  (`pkg/testutil/certpolicy.go:148`) reduces a certificate to its policy
  fields, and the `TestCertificatePolicy_*` suites
  (`pkg/ca/certpolicy_test.go`,
  `pkg/acme/admin/certpolicy_test.go`) assert every issuance path and
  endpoint lands on the seam, that a profile change reaches each path, that
  a spec without a profile is refused, and that an incomplete `Issuer` is
  refused.

### Built-in profiles

`NewDefaultProfileRegistry` (`profiles.go:63`, filled by
`registerBuiltinProfiles` at `profiles.go:75`) registers, keyed by lowercase
name: `server`, `client`, `tls-peer` (`ProfileNameTLSPeer`,
`profile_tlspeer.go:28`), `code-signing`, `document-signing`
(`ProfileNameDocumentSigning`, `profile_documentsigning.go:29`), `publisher`,
`email`, `ocsp-responder`, `timestamping`, `ca` (`ProfileNameCA`, `profiles.go:411`), `acme-leaf`
(`ProfileNameACMELeaf`, `profiles.go:513`), the TCG set `tcg-ek`, `tcg-ak`,
`tcg-iak`, `tcg-idevid`, `tcg-lak` (`profiles.go:566-570`),
`fido2-attestation` (`profile_fido2.go:42`), `dice-idevid`
(`profile_dice.go:38`), `ipsec-vtep` and `x509-svid`
(`profile_ipsec_svid.go:35`, `:38`).

`timestamping` issues its extended key usage extension critical, listing
id-kp-timeStamping alone, as RFC 3161 section 2.3 requires of a TSA
certificate and as the image verifier enforces. crypto/x509 encodes the
extension it derives from `ExtKeyUsage` non-critical, so the profile's
`Apply` (`profiles.go:389`) supplies its own in `ExtraExtensions`, replacing
any already there.

A CA's registry is `(*CA).Profiles()` (`ca_extensions.go:348`).
`ProfileRegistry.Register(name, profile)` (`interface.go:842`, implemented at
`profiles.go:113`) adds or replaces a profile; `NewProfileBuilder`
(`profiles.go:849`) with `WithKeyUsage`, `AsCA` and `Build` composes one.

**TLS peer profile.** `tls-peer` (`NewTLSPeerProfile` at
`profile_tlspeer.go:63`) issues one certificate for a peer that both serves
and dials mutual TLS, such as a go-quicbaas fleet agent: digitalSignature and
keyEncipherment, EKU serverAuth and clientAuth, basic constraints present with
cA false. Names and identity come from the request. It is never a CA: a CSR
whose basic constraints assert cA or carry a path length (`ValidateCSR`), a
certificate request with `IsCA` or a path length (`Apply`), and a finished
template asserting cA or carrying its own basic constraints extension
(`ValidateTemplate`) are refused with `ErrCARequestNotPermitted`; a path
length is refused whatever its value, a negative one included. A finished
template carrying its own extended key usage extension, or missing serverAuth
or clientAuth, is refused with `ErrExtKeyUsageNotPermitted`. Its default
validity is `client`'s 365 days and it is a `LifetimeBoundedProfile` capped at
398 days: CSR signing refuses a longer request, and `ValidateTemplate` refuses
a longer template, so `Issuer.Issue` (and `xkmsctl cert issue`) cannot pass the
cap either. The sign route treats it as a login profile
(`issuesLoginCertificate`, `pkg/xkms/servicer_ca.go`), so it goes through
`client`'s tenant checks and gets the same tenant SPIFFE SAN.

**FIDO2 attestation profile.** `NewFIDO2AttestationProfile(permitted ...[16]byte)`
(`profile_fido2.go:136`) issues WebAuthn §8.2.1 packed-attestation
certificates: digitalSignature, no EKU, basic constraints present with cA
false; subject C and O from the CA, OU `Authenticator Attestation`, CN from
the request; the AAGUID extension non-critical. The AAGUID must be on the
allowlist, which with no arguments is `XKeyAAGUID` alone
(`profile_fido2.go:71`); anything else is
`ErrFIDO2AttestationAAGUIDNotPermitted` (`errors.go:640`).

**Code-signing profile.** `code-signing` (`ProfileNameCodeSigning`,
`NewCodeSigningProfile` at `profile_codesigning.go:81`) validates the CSR
rather than reshaping it: a request that breaks a rule is refused with that
rule's error, and no field is ever dropped silently. It issues cA false
(basic constraints asserted), digitalSignature, EKU codeSigning, a subject of
exactly one RDN holding one non-empty CN, and no SANs; 365 days by default and
460 days at most (CA/B Forum CS BR §6.3.2).

| The CSR (or the issuing call) | Is refused with |
|---|---|
| has a subject other than a single CN, or an empty CN | `ErrSubjectNotCommonNameOnly` |
| requests subjectAltName, or `SignOptions.SANS` adds names | `ErrSubjectAltNameNotPermitted` |
| requests BasicConstraints with cA true | `ErrCARequestNotPermitted` |
| requests a KeyUsage other than digitalSignature alone | `ErrKeyUsageNotPermitted` |
| requests an ExtKeyUsage other than codeSigning alone | `ErrExtKeyUsageNotPermitted` |
| asks for a lifetime above 460 days | `ErrValidityExceedsProfile` (refused, never clamped) |

The checks run through the optional `CSRValidator` contract
(`ValidateCSR(csr *x509.CertificateRequest) error`,
`profile_contracts.go:84`), which `CA.SignCSR` calls before it resolves the
lifetime or builds the template (`ca.go:3020`).

**Key binding.** `SignOptions.BoundKey *types.KeyAttributes` (`types.go:547`)
names a key in the CA's keystore, under any profile. The CSR is refused unless
its public key is that key's public key, compared as marshalled SPKI
(`ca.go:3153`): a key the keystore does not hold is `ErrBoundKeyNotFound`, a
different key `ErrBoundKeyMismatch`, and a CA built without a keystore
`ErrKeyStoreRequired`. The SDK re-exports these as
`xkms.ProfileNameCodeSigning`, `xkms.CSRValidator`,
`xkms.TrustedCASignOptions` and `xkms.ErrCA*`:

```go
cert, err := trustedCA.SignCSR(ctx, csrPEM, &xkms.TrustedCASignOptions{
    Profile:  xkms.ProfileNameCodeSigning,
    BoundKey: attrs, // *xkms.KeyAttributes of the signing key
})
if errors.Is(err, xkms.ErrCABoundKeyMismatch) {
    // the CSR was not made over the named key
}
```

**Document-signing profile.** `document-signing` (`NewDocumentSigningProfile`
at `profile_documentsigning.go:80`) certifies a key that signs documents. It
holds a request to the rules of `code-signing`: the subject is one common name,
there are no SANs, basic constraints are asserted with cA false, the key usage
is digitalSignature, and the lifetime is 365 days by default and 460 at most.
The extended key usage is id-kp-documentSigning alone (1.3.6.1.5.5.7.3.36,
RFC 9336 section 3). The certificate therefore fails where code signing or TLS
is required, and theirs fails where document signing is.

The refusals are those of the table above, with documentSigning in place of
codeSigning. The issuing call is held to them too: names, a CA certificate,
or an extension supplied in place of one the profile sets
(`ErrProfileExtensionOverride`) are refused. When the CA generates the key, a
refused request leaves none behind.

`VerifyDocumentSigningChain(cert, intermediates, roots)`
(`profile_documentsigning.go:209`) is the relying party's check. crypto/x509
has no constant for this usage and never judges it, so `VerifyChain` and
`VerifyWithOptions` cannot require it. The call returns the valid chains, or:

| Condition | Error |
|---|---|
| `roots` is nil or empty; the system roots are never used | `ErrRootNotFound` |
| the certificate lacks documentSigning (any-usage does not count) or digitalSignature, or is a CA | `ErrNotDocumentSigning` (`profile_documentsigning.go:43`) |
| an issuing certificate restricts its usages to neither documentSigning nor any usage | `ErrNotDocumentSigning` |
| the certificate is outside its validity now | `ErrCertificateExpired`, `ErrCertificateNotYetValid` |

It does not check revocation; use `VerifyAgainstCRL` for that. The SDK exports
the profile and the call as `xkms.ProfileNameDocumentSigning`,
`xkms.NewDocumentSigningProfile`, `xkms.VerifyDocumentSigningChain` and
`xkms.ErrCANotDocumentSigning`.

### TCG naming and defaults

Hosts using `sdk/go/acme` (package `trustedca`) configure
`CAConfig.TCGConfig` with `&trustedca.TCGConfig{TrustAnchors: &truststore.Config{...}}`,
where `truststore` is `sdk/go/truststore`. The SDK re-exports the CA's
`ErrTCGEKCertUntrusted` sentinel as `trustedca.ErrTCGEKCertUntrusted` for
`errors.Is` checks on EK verification failures.

- An IAK certificate's CN is `IAKCommonName(model, serial)` →
  `iak-<model>-<serial>` (`tcg.go:528`); `IAKCertificateReader`
  (`interface.go:870`) reads one back. The SDK re-exports both
  (`sdk/go/acme/ca.go:44`, `:129`).
- TCG device certificates carry NotAfter `99991231235959Z`, the RFC 5280
  "no well-defined expiration" value (`tcg.go:51`), and NotBefore one minute
  in the past to absorb clock skew (`tcg.go:248`, `tcg_lak.go:188`).
- Private extensions under the arc 1.3.6.1.4.1.29377.101
  (`tcg_oids.go:120-136`): `tp-issuerKeyStore` (.1), `tp-keyStore` (.2),
  `tp-fips140` (.3), `tp-tenantID` (.20), `tp-networkZone` (.21); built by
  `CreateTPIssuerKeyStoreExtension`, `CreateTPKeyStoreExtension` and
  `CreateTPFIPS140Extension` (`tcg_oids.go:314`, `:300`, `:327`).
  Planned ([plans/4761.md](../plans/4761.md)): `tp-fips140` carries the revision
  of FIPS 140, the level, the plus flag and the number of the module's
  certificate, how the level was established, and whether that certificate was
  historical on the day of issue. The CA writes it and
  `tp-keyStore` from evidence it has checked; a level that a client of ours
  states for a software key of its own FIPS build is marked as declared.
  `CreateTPMSpecificationExtension` (`tcg_oids.go:200`) encodes the TCG TPM
  specification attribute.
- The arc 1.3.6.1.4.1.29377.102 holds EAT profiles. 1.3.6.1.4.1.29377.102.1
  and its revision .102.2 are the EAT profile trusted-firmware's DICE devices declare
  ([dice-device-identity/eat-profile.md](../dice-device-identity/eat-profile.md) §1).
- Hybrid (classical + post-quantum) certificates carry
  `OIDQuantumAlgorithm` (…29377.101.10) and `OIDQuantumSignature`
  (…29377.101.11) (`tcg_oids.go:125-126`).

### Revocation, OCSP and TLS helpers

- `VerifyAgainstCRL(cert, crlDER) (bool, error)` (`revocation.go:412`,
  SDK alias `sdk/go/ca.go:593`) checks one certificate against a DER CRL the
  caller already holds.
- `OCSPResponderConfig` (`ocsp.go:71`): `CacheTTL`, `NextUpdate` (default 7
  days) and `MaxCacheEntries`, which bounds the response cache because a
  request may name any serial (go-xkms#1263). Zero fields take
  `DefaultOCSPResponderConfig()`.
- `TLSBundle`, `TLSBundleWithCrossSigner` and `TLSConfigWithXSigner`
  (`tls_extensions.go:43`, `:98`, `:136`) build TLS material from the CA,
  with or without a cross-signer.

### Overlay identity surface (`pkg/ca`)

| Symbol | Purpose |
|---|---|
| `ProfileNameIPsecVTEP`, `NewIPsecVTEPProfile` | IKEv2 endpoint profile: `id-kp-ipsecIKE` (`OIDIPsecIKE`, 1.3.6.1.5.5.7.3.17) as the only EKU, digitalSignature, cA false; ECDSA P-256/P-384 or RSA ≥ 3072 |
| `ProfileNameX509SVID`, `NewX509SVIDProfile` | SPIFFE X.509-SVID leaf: serverAuth + clientAuth, digitalSignature (+ keyEncipherment for RSA), cA false; ECDSA P-256/P-384/P-521, RSA ≥ 2048, Ed25519 |
| `NameConstraints` | RFC 5280 name constraints; `Validate` refuses nil or host-bit ranges and malformed domains |
| `SubordinateCARequest`, `SubordinateIssuer`, `(*CA).IssueSubordinateCA` | certify a caller-held key as a name-constrained CA (pathLen 0 unless `AllowSubordinates`; default lifetime `DefaultSubordinateLifetime`, never past the issuer) |
| `CertificateSpec.NameConstraints` | constraints for `Issuer.Issue`; refused on a non-CA template |
| `SignOptions.Validity` | lifetime as a duration; overrides `ValidityDays` |
| `CallerSANProfile`, `LifetimeBoundedProfile`, `TemplateValidator` | optional profile contracts |
| `AttestationEvidence`, `OIDAttestationEvidence`, `CreateAttestationEvidenceExtension`, `ParseAttestationEvidenceExtension` | the `tp-attestationEvidence` extension |

`TrustedCA` is unchanged: `IssueSubordinateCA` lives on `*CA` behind the separate
`SubordinateIssuer` interface, so existing `TrustedCA` implementations keep
compiling. Assert `trustedCA.(ca.SubordinateIssuer)`.

The extension, OID 1.3.6.1.4.1.29377.101.23 (non-critical):

```asn1
AttestationEvidence ::= SEQUENCE {
    verdictID           UTF8String,
    pcrDigestAlgorithm  OBJECT IDENTIFIER,  -- id-sha256 | id-sha384 | id-sha512
    pcrDigest           OCTET STRING,       -- length matches the algorithm
    attestedAt          GeneralizedTime     -- UTC, one-second precision
}
```

Overlay-profile invariants:

- Under a `CallerSANProfile`, the CSR's subject and names never reach the
  certificate. Every caller-supplied name must parse (`ErrInvalidSAN`); none
  at all is `ErrCallerSANsRequired`.
- `SPIFFETrustDomain`, `SPIFFEKind` or `SPIFFEName` with a caller-named profile
  is `ErrTenantSPIFFEWithCallerSANs`. `TenantID` alone is accepted: it only
  records which tenant may revoke the certificate.
- A caller-named certificate with an empty CommonName (an SVID may have no
  subject) is not written to the CN-keyed certificate store. It stays
  revocable, because `RevokeCert` takes the certificate and its tenant is
  recorded by serial.
- A lifetime above a `LifetimeBoundedProfile`'s maximum is
  `ErrValidityExceedsProfile`. It is never clamped.
- `Issuer.Template` refuses any leaf whose names violate the issuer's name
  constraints (`ErrNameConstraintViolation`), and runs the profile's
  `ValidateTemplate` last, after extra extensions are attached.
- `ipsec-vtep` refuses a duplicate or undecodable evidence extension
  (`ErrInvalidAttestationEvidence`).
- A relying party verifying an `ipsec-vtep` certificate with `crypto/x509` must
  pass `ExtKeyUsageAny`; Go's default EKU check requires serverAuth.

### Fleet agent claim

The fleet agent claim marks a certificate as issued to a fleet agent. Only the
issuing call stamps it; it is never copied from a CSR (go-xkms#1686).
go-quicbaas's fleet enrolment row (go-quicbaas#1821) consumes it through
`sdk/go`.

The claim is `tp-fleetAgent`, OID 1.3.6.1.4.1.29377.101.25. It is a private
extension (RFC 5280 §4.2), non-critical, and its value is DER NULL
(`05 00`). The claim is the extension's presence, as with id-pkix-ocsp-nocheck
(RFC 6960 §4.2.2.2.1) (`pkg/ca/fleet_agent.go:37`, `:41`):

```asn1
FleetAgent ::= NULL
```

A standard form was considered first. None fits:

| Form | Why it does not fit |
|---|---|
| SPIFFE ID URI SAN | An X.509-SVID carries exactly one URI SAN (X.509-SVID §2), already used for the workload's identity. The SPIFFE kind is chosen by the caller and CSR URIs are copied, so it cannot be issuer-only. |
| Extended key usage (RFC 5280 §4.2.1.12) | An EKU states what the key may be used for, and the issuance profile owns the EKU extension. Being a fleet agent is a role of the subject, not a purpose of the key. |
| Subject OU | OU[0] is the tenant, and the other OUs come from the CSR. |
| subjectDirectoryAttributes (RFC 5280 §4.2.1.8) | RFC 5280 says it is not recommended as an essential part of the profile, so relying parties need not process it. |

| Symbol | Purpose |
|---|---|
| `SignOptions.FleetAgent` | stamps the claim (`pkg/ca/types.go:662`) |
| `OIDFleetAgent` | the extension's OID (`pkg/ca/fleet_agent.go:37`) |
| `VerifyFleetAgentClaim(cert, opts)` | accepts the claim only on a certificate that chains to `opts.Roots` (`pkg/ca/fleet_agent.go:112`) |
| `ErrFleetAgentClaimRequested` | a CSR requested the claim (`pkg/ca/fleet_agent.go:47`) |
| `ErrFleetAgentClaimReserved` | `SignOptions.ExtraExtensions` carried the claim (`:52`) |
| `ErrFleetAgentClaimAbsent`, `ErrFleetAgentClaimMalformed`, `ErrFleetAgentClaimUntrusted` | verifier outcomes (`:55-64`) |

`sdk/go` re-exports these names as `OIDFleetAgent`, `VerifyFleetAgentClaim` and
`ErrCAFleetAgentClaim*` (`sdk/go/ca.go:822-835`). `FleetAgent` comes through
the `TrustedCASignOptions` alias.

Fleet agent invariants:

- Every PKCS#10 path reaches the CA through `signVerifiedCSR`. That covers
  `SignCSR`, `SignCSRRaw`, `SignCSRWithSPIFFE`, and so every transport and
  ACME. It refuses a CSR whose extensionRequest attribute (RFC 2986 §4.1,
  RFC 2985 §5.4.2) carries the claim, before any profile runs
  (`pkg/ca/ca.go:2915`, `pkg/ca/fleet_agent.go:75`). The CSR is refused, not
  filtered, so a client that asked for the claim learns it was not granted.
  The refusal is 400 on REST, `InvalidArgument` on gRPC and unix, and invalid
  params on MCP (`pkg/api/rest/handlers_ca.go:97`,
  `pkg/api/grpc/service_ca.go:182`, `pkg/api/mcp/errors_cert.go:63`).
- `issueSignedSpec` adds the claim only from `SignOptions.FleetAgent`, on every
  issuance branch. It refuses `ExtraExtensions` that already carry it, and it
  never writes into the caller's slice (`pkg/ca/ca.go:3319`,
  `pkg/ca/fleet_agent.go:87`).
- `FleetAgent` is in-process only: no transport request field sets it, so it
  needs no permission.
- The claim is only as good as its issuer. `VerifyFleetAgentClaim` requires
  `opts.Roots`, so it never falls back to the system trust store. It rejects a
  critical or non-NULL claim before checking the chain, and it rejects a
  certificate that does not chain to those roots with
  `ErrFleetAgentClaimUntrusted`, even if it carries the same extension.
  `opts.KeyUsages` defaults to `ExtKeyUsageAny`.

## Exported surface — `pkg/spiffe` (re-exported by `sdk/go/spiffe`)

| Name | Contract |
|---|---|
| `ParseTrustDomain(name) (TrustDomain, error)` | bare name only; `[a-z0-9._-]`, at most 255 bytes |
| `TrustDomain.ID(segments...)`, `TrustDomain.IDFromPath(path)` | build `spiffe://<td>/<path>`; each segment non-empty, not `.`/`..`, `[A-Za-z0-9._-]`; a segment carrying `/` is refused, never split |
| `ParseWorkloadID(s)`, `WorkloadIDFromURL(u)` | validate a SPIFFE ID; no user info, port, query, fragment, trailing `/`; at most 2048 bytes |
| `WorkloadID.TrustDomain`, `.Path`, `.String`, `.URL`, `.IsZero` | accessors; `URL()` is ready for a template's `URIs` |
| `WorkloadID.MemberOf(td)` | trust-domain membership |
| `WorkloadID.HasPathPrefix(prefix)` | whole-segment prefix match; `"/"` admits everything; an invalid prefix admits nothing |
| `ValidatePath`, `ValidatePathPrefix` | the path and prefix rules above |
| `InvalidIDError{Input, Err}` | wraps one sentinel: `ErrTrustDomainEmpty`, `ErrTrustDomainCharacters`, `ErrTrustDomainTooLong`, `ErrSchemeInvalid`, `ErrSegmentEmpty`, `ErrSegmentDotted`, `ErrSegmentCharacters`, `ErrIDTooLong`, `ErrIDComponents`, `ErrPathPrefixInvalid` |
| `ID`, `BuildURI`, `ParseID`, `TenantFromURIs`, `KindUser`, `KindService` | the tenant-scoped shape, unchanged |

The tenant-scoped shape keeps its own, looser name rules: usernames such as
e-mail addresses are valid tenant names and are not SPIFFE path segments.

## Invariants

- **Every issued certificate carries its tenant as `Subject.OrganizationalUnit[0]`**
  (go-xkms#1557, SPEC `tenant-subject-ou`). `StampTenant`
  (`pkg/certsubject/subject.go:65`, aliased as `ca.StampTenant` in
  `pkg/ca/tenant_subject.go`, a leaf package so pkg/xkms can call it) is the one place a certificate gets its
  tenant: a `pkix.Name` subject has every OU replaced by `[tenant]` (OUs in
  `ExtraNames` are dropped), never appended to; a caller-chosen `RawSubject`
  (go-qrdb's `CN, OU=<tenant>, OU=<profile>` ceremony) has its first OU set to
  the tenant, or the tenant inserted before the CN, and is kept byte for byte
  when it already names the tenant. An empty tenant is refused with
  `ErrTenantRequired`; the system tenant's own certificates name
  `qrdbsdk.SystemTenantID`. `qrdbsdk.TenantFromClientCert` reads the tenant
  back only when the first OU and the trust domain of the certificate's SPIFFE
  ID SAN are both present and agree; an OU alone names no tenant. The tenant is the
  request's, never one the CSR asserts:
  - `SignCSR`/`IssueCertificate*` through the `issueSignedSpec` funnel
    (`pkg/ca/ca.go:3332`) take `SignOptions.TenantID` / `CertificateRequest.TenantID`;
  - TCG EK, AK, IAK and IDevID (`pkg/ca/tcg.go:240`, `:466`, `:705`, `:738`)
    take `CertificateRequest.TenantID`;
  - the xkms servicers pass the authenticated caller's tenant (`callerTenant`,
    `pkg/xkms/servicer_ca_tcg.go:96`, `:127`, `:159`, `:202`,
    `pkg/xkms/servicer_piv.go:135`,
    and `SignCSR`'s `SignCSRWithSPIFFE` call in `pkg/xkms/servicer_ca.go`);
  - the init ceremony passes go-qrdb's `SignCSROptions.TenantID`
    (`pkg/init/ca_adapter.go:97`) or the system tenant (`:131`), first-boot
    admin enrollment the admin's tenant or the system tenant
    (`pkg/init/firstboot_adapter.go:101`), and the node's own transport and
    server certificates the system tenant (`pkg/server/server.go:3183`,
    `pkg/trust/clusterca/acme.go:315`);
  - the PIV slot self-signed certificate (`GeneratePIVKey` and
    `SelfSignExistingPIVKey`) the caller's tenant, or the system tenant without
    an identity (`buildAndStoreSelfSigned`, `pkg/xkms/piv_manager.go:932`);
  - the xkmsd bootstrap listener certificate the system tenant, and a persisted
    one without it is regenerated (`ensureBootstrapCert`,
    `pkg/server/unified_tls.go:323`);
  - a hybrid (classical + ML-DSA) leaf certificate the caller's `tenantID`,
    stamped on the working copy before the first signature, and an empty
    tenant is refused with `ErrTenantRequired` (`CreateHybridCertificate`,
    `pkg/ca/hybrid.go:151`). A hybrid CA template with a tenant is stamped the
    same way; one without a tenant belongs to the system hierarchy and keeps
    its subject;
  - the PIV login factor's enrollment certificate the enrolling tenant
    (`Enroll`, `pkg/factor/piv/factor.go:168`), and a PIV decoy certificate the
    tenant of the holder it imitates (`pkg/factor/piv/decoy.go:138`);
  - a virtual TPM's EK certificate the tenant of the request
    (`pkg/ca/tcg_vtpm_ek.go:431`);
  - ACME issuance is in [acme-issuance](../acme-issuance/engineering.md#invariants).

  A tenant's own CA certificates carry the tenant as well, set where their
  subject is built: the per-tenant ACME roots and intermediates
  (`pkg/acme/admin/tenant_service.go`) and the tenant's go-qrdb login CA
  (`selfSignTenantLoginCA`, `pkg/server/tenant_ca_keyprovider.go`).

  `Issuer.Template` (`pkg/ca/issuance.go`) checks the finished subject of every
  issuance whose request names a tenant, after the profile has run. A subject
  whose first OU is not that tenant is refused with `ErrOwnerOUMissing`
  (`CheckOwnerOU`, `pkg/ca/owner_ou.go`). The system CA hierarchy, the FIDO2
  attestation profile and the TCG LAK are exempt. Tests:
  `pkg/ca/owner_ou_issuer_test.go`,
  `pkg/acme/admin/tenant_ca_owner_ou_test.go`.

  Not stamped: the system CA hierarchy (its root and intermediates), whose
  subject names the CA; the TCG LAK, whose
  subject must be empty; and the FIDO2 attestation profile, which rewrites the
  subject to WebAuthn §8.2.1's fixed OU after the tenant is required; and the
  virtual-authenticator attestation CSR
  (`pkg/fido2/authenticator/attestation.go:183-186`), whose Subject-OU WebAuthn
  Level 2 §8.2.1 fixes to `AttestationCertificateOU`, as for the FIDO2 profile.
- **Certificate storage is confined to the caller's tenant** (go-xkms#1228).
  The `XKMSService` certificate methods resolve the backend with
  `resolveTenantBackend` (`pkg/xkms/servicer_cert.go:50-305`), so a tenant's
  certificates live under `{tenant}/{keyID}` (`pkg/xkms/backend_tenant.go:70`)
  and its listing is filtered to that prefix
  (`pkg/xkms/backend_tenant.go:176`). REST, gRPC and MCP call these methods and
  nothing else; none may reach the certificate store through an unscoped
  backend. A key ID is validated before use and `/` is refused, so no ID
  crosses a namespace. Another owner's certificate must answer exactly as a
  missing one; the cross-tenant tests compare the two responses byte for byte
  (`pkg/api/rest/handlers_certseal_crosstenant_test.go`,
  `pkg/api/grpc/service_certseal_crosstenant_test.go`,
  `pkg/api/mcp/handlers_certseal_crosstenant_test.go`).
- **A CA-issued certificate's revoke is confined to its issuing tenant**
  (go-xkms#1229). `signCSR` (`pkg/ca/ca.go`) — the single issuance site
  shared by `SignCSR`/`SignCSRWithSPIFFE` and
  `IssueCertificate`/`IssueCertificateWithProfile` — records the tenant the
  certificate was issued for (`""` for the system/platform scope) against
  its serial via `recordCertTenant`, in the same `revocationStore` as
  `recordIssuedKey` (`pkg/ca/ca_extensions.go`, `cert-tenant/<serial-decimal
  >.json`). `XKMSService.RevokeCertificate` (`pkg/xkms/servicer_ca.go`)
  reads it back with `CertificateTenant` and runs it through the same
  `ownTenant` (`pkg/xkms/tenant_binding.go:107`) every other
  tenant-scoped operation uses: every caller may revoke only its own
  tenant's certificates — a system-tenant caller only the system/platform
  scope's own (`""`), never a tenant's (go-xkms#1406). `IssueCertificate` binds `req.TenantID`
  the same way before forwarding it, so a tenant-scoped caller cannot mint
  a certificate attributed to a different tenant either. A TCG
  device-identity certificate (EK/AK/IDevID) the CA signs records the
  request's tenant the same way (`issueTCGCertificate`, `pkg/ca/tcg.go`;
  empty for the system scope), so it is revocable only by that tenant, and a
  system-tenant caller is refused for a tenant's EK/AK/IDevID certificate. A
  certificate with no record — a TCG certificate signed by a caller-supplied
  Signer, the CA's own root/intermediate certificates, and a certificate
  issued before the record existed — resolves to the system/platform scope,
  reachable only by a system-tenant caller. `certs:revoke` (and `certs:generate`) is
  the same permission on every transport (REST, gRPC, MCP); go-qrdb's
  built-in Admin role grants it by default in every tenant it is seeded
  into, including the system tenant, so both a system admin and a tenant
  admin hold it without any xkms-side default-grant registration.
- **A malformed certificate is a request fault.** `certFromPEM`
  (`pkg/xkms/servicer_cert.go:356`) returns `ErrInvalidEncodingPEM` (via
  `ErrPEMBlock` for a wrong block type) or `ErrCertificateParse`, which matches
  `ErrInvalidCertificate` (`pkg/xkms/errors.go:211`, `:901`); every transport
  maps both to its invalid-argument code.
- **`Init` is once.** A second `Init` returns `ErrAlreadyInitialized` rather
  than replacing the root. `Load` is the idempotent startup path.
- **`Load` resolves every identity's key attributes through the same
  `getCAKeyAttributes` default-filling `Init` uses**, never the bare
  `Identity.ToKeyAttributes`. An identity's `KeyConfig` that leaves key-type
  unset still stores and loads under the same `KeyTypeCA`-defaulted
  attributes on every call; the two paths must never diverge (go-xkms#793).
  See "CA reload / restart persistence" under Persistence.
- **Only the certificate store's DAO reporting the entity not found
  (`qrdbsdk.IsDAONotFound`) becomes `ErrCertificateNotFound`.** A
  `certStore.GetCertificate` failure for any other reason (a corrupt or
  undecodable persisted record, a datastore failure) is returned as a distinct error that does not satisfy
  `errors.Is(_, ErrCertificateNotFound)`, so a caller — in particular
  `pkg/server`'s `initializeCA` — can never mistake damaged existing state
  for an empty store (`wrapCertLookupError`, go-xkms#793).
- **Every operation requires `IsInitialized()`.** Issuance against an
  uninitialized CA fails closed.
- **`getOrGenerateCAKey` (`pkg/ca/ca.go`) generates a key only when the
  backend's `GetKey` reports it does not exist yet** —
  `errors.Is(err, backend.ErrKeyNotFound)`, per the contract in
  [`../crypto-backends/engineering.md`](../crypto-backends/engineering.md#error-semantics).
  Any other `GetKey` failure (a TPM transient fault, a PKCS#11 login
  failure, cloud KMS throttling, an I/O error against the metadata store)
  returns `ErrKeyRetrievalFailed` and generates nothing (#801). Treating
  "the backend could not answer" the same as "no key yet" would silently
  replace a hardware-backed CA signing key the first time its backend had a
  bad moment.
- **Serial numbers are unique and never reused**, including across revocation.
- **`Verify` returns chains, not a boolean**, so callers can inspect which path
  validated. An empty result with a nil error is not success.
- **`ImportAttestation*` stores; `VerifyAttestationQuote` decides.** Never treat
  a successful import as a successful verification.
- **`CABundleFiltered` is not cosmetic.** A relying party that cannot handle the
  CA's other algorithm must be given the filtered bundle, or chain building
  fails at the far end.
- **Concurrency.** Issuance is safe for concurrent use; `Init` is not, and is
  documented as a startup-only call.
- **The persisted CRL artifact is the source of truth; `certStore`'s
  `StoreCRL`/`GetCRL` is a cache, never authoritative.** `CA.CRL` checks the
  cache first, but a miss or a stale cached entry always falls through to
  `ca.revocationStore` — never to signing without first
  checking there.
- **CRL `Number` is monotonic per issuer, derived from the previously
  persisted artifact, not from wall-clock time.** Two regenerations inside
  the same clock tick — refresh-on-revoke firing twice in quick succession,
  or a test with a fixed injected clock — still produce strictly increasing
  numbers. Only `ErrCRLNotFound` starts the sequence at 1; a store fault or
  an unparseable persisted number fails generation with `ErrStorageError`
  (`nextCRLNumber`, `pkg/ca/crl_persistence.go:181`).
- **Revocation reads fail closed (#1116).** `IsRevoked`, `Verify`,
  `VerifyPeerCertificate`, OCSP, CRL generation and `Load` report "not
  revoked" only for a definite `storage.ErrNotFound`. A store fault is
  `ErrStorageError` with the storage cause kept in the chain
  (`pkg/ca/ca_extensions.go:1606`, `pkg/ca/crl_persistence.go:156`); a record
  that does not decode, or names a serial other than the one its key is
  for, is `ErrRevocationRecordCorrupt` naming the key
  (`pkg/ca/ca_extensions.go:1632`, `pkg/ca/errors.go:147`). `Load` refuses to
  bring up a CA over a corrupt record rather than skip it.
  `VerifyPeerCertificate` returns `ErrPeerVerificationFailed` joined with
  the `IsRevoked` error (`pkg/ca/tls.go:527`, `:563`); OCSP answers
  `ocsp.Unknown` with `ErrOCSPStorageError` joined with the cause
  (`pkg/ca/ocsp.go:245`); CRL generation returns `ErrCRLGenerationFailed`
  joined with the cause and publishes nothing.
- **Cluster visibility.** A serial missing from the in-memory map is read
  through to `revocationStore` (`lookupRevocation`,
  `pkg/ca/ca_extensions.go:1680`), and a CRL is built from the store's full
  record set (`pkg/ca/crl_persistence.go:285`), so a revocation recorded on
  any node is enforced and published by every node. Store hits are cached
  (`cacheRevocation`, `pkg/ca/ca_extensions.go:1655`); misses never are.
- **Staleness is a read-time decision, not a write-time one.** There is no
  leader election and no background CRL scheduler; any instance may sign a
  refresh. A read past the persisted `NextUpdate` regenerates before
  answering; a read before it never signs.
- **A TCG DevID certificate carries its §8.1 subjectAltName or it is not
  issued.** The hardwareModuleName and permanentIdentifier are a SHALL and are
  derived from the endorsement key certificate the CSR carries, so a request
  without one, or whose TPM manufacturer code cannot be determined, is refused
  (`ErrTCGInvalidEKCert`, `ErrTCGEKManufacturerUnknown`). Extension
  construction never swallows an error: `ErrTCGMandatoryExtension` refuses
  issuance instead.
- **The §8.2 assertions are certificate policies, not extensions, and the
  fixed and restricted assertions are mutually exclusive.** An IAK carries
  verifiedTPMResidency and verifiedTPMRestricted; an IDevID carries
  verifiedTPMResidency and verifiedTPMFixed. §8.2 makes each pairing with the
  other a MUST NOT.
- **TCG TPM attributes are subjectAltName directoryName entries, never
  standalone extensions.** tcg-at-tpmManufacturer, tpmModel and tpmVersion
  are attribute types, not extension identifiers; an extension under one of
  those OIDs is read by nothing. An EK certificate once recorded its
  manufacturer that way, and every IDevID enrollment of a TPM endorsed here was
  refused with `ErrTCGEKManufacturerUnknown`. The standalone encoders
  (`CreateTPMManufacturerExtension`, `CreateTPMModelExtension`,
  `CreateTPMVersionExtension`) were removed with it.
- **The device serial number lives in the subject, the device model under
  tcg-at-platformModel.** Neither belongs under tcg-at-tpmModel or
  tcg-at-tpmVersion, which name the TPM's own model and firmware version.
- **A CSR whose keys are not Template H-0 with the §7.3.6.6 key policy is
  refused.** `tpm2.AssertDevIDKeyConformant` applies to a received public area
  the attribute and policy half of the rule provisioning applies before
  `TPM2_CreatePrimary`: Restricted per key kind, Signing, decrypt CLEAR,
  fixedTPM, fixedParent, userWithAuth, adminWithPolicy, and `authPolicy ==
  DevIDKeyPolicyDigest(kind, nameAlg)`. The creation-only rules — the §7.3.1
  unique string and the H-1..H-4 parameters — are not applied to a received
  public area: `TPM2_CreatePrimary` consumes the unique string as derivation
  input and returns a public area holding the generated key instead, so
  demanding it server-side would refuse every genuine device.
- **The EK certificate chain IS verified against a configured
  TPM-manufacturer truststore**, per §6.1.2 step 5b and §6.2.2 step 4b
  (`verifyEKCertificateChain`, `pkg/ca/tcg_ek_trust.go`), before
  `SignTCGCSRIDevID`, `EnrollDevice` or `VerifyTCG_CSR_IDevIDBytes` do
  anything else with the EK certificate -- including generating the
  `TPM2_MakeCredential` challenge, which only proves possession of the EK
  private key, not that the EK belongs to a genuine TPM. The trust anchors
  are `MultiIdentityCAConfig.TCGConfig.TrustAnchors`
  (`pkg/attestation/truststore.Config` -- the same shape
  `pkg/config.AttestationConfig` uses for the "tpm2" attestation format,
  reused rather than duplicated). **A CA with no anchors configured refuses
  every EK certificate with `ErrTCGEKCertUntrusted`; there is no fallback to
  residency-only proof.** This is a breaking behavior change for any
  deployment enrolling TCG-CSR-IDEVID devices: `ca.tcg-config.trust-anchors`
  (or the equivalent `CAConfig.TCGConfig`) must name at least one
  TPM-manufacturer root before enrollment will succeed.
  `requireTCGEKCertificateEKU` additionally requires the tcg-kp-EKCertificate
  extended key usage (2.23.133.8.1) or anyExtendedKeyUsage on the leaf.
  `parseEKCertificateChain` accepts intermediates the device concatenated
  after the leaf in a PEM-encoded EkCert field; `stripTCGEKQuirks` accepts
  the TCG EK Credential Profile's critical-subjectAltName-with-only-a-
  directoryName encoding without weakening any other check
  `x509.Certificate.Verify` performs.

## Error semantics

`pkg/ca/errors.go` holds the vocabulary — typed errors, never `fmt.Errorf`.
The lifecycle and validation errors named in the interface contract are
`ErrAlreadyInitialized` and `ErrInvalidConfig`; key-layer failures surface as
the keystore errors from `pkg/xkms/errors.go`
(see [`../key-management/engineering.md`](../key-management/engineering.md)).
`ErrRevocationRecordCorrupt` is the revocation readers' fail-closed error for
a persisted record that cannot be decoded (#1116, see the invariant above).
`ErrKeyRetrievalFailed` is `getOrGenerateCAKey`'s fail-closed error for a
backend `GetKey` failure that is not a genuine not-found result (#801, see
the invariant above).
The chain importer's refusals are `ErrPKIFetchRefused` (scheme, destination
address or redirect count), `ErrPKIFetchTooLarge` (body over the cap),
`ErrAIAIssuerSignatureInvalid`, `ErrAIALoop` and `ErrAIADepthExceeded`
(`pkg/ca/errors.go:245-261`). A download that fails for any other reason,
including a non-200 status, stays `ErrStorageError`.

Transport mapping is in `pkg/api/rest/handlers_ca.go` /
`handlers_ca_bundle.go` / `handlers_ca_tcg.go`, `pkg/api/grpc/service_ca_bundle.go`,
and `pkg/api/mcp/handlers_ca.go` / `handlers_ca_tcg.go`. `ErrCRLNotFound` maps
to `404`; `ErrNotInitialized` maps to `503`; both are declared in
`pkg/ca/errors.go` and joined into REST's `caErrorStatusMap` by
`errors.Is`, so they map correctly even wrapped in `xkms.ErrCAOperation`.

### gRPC/Unix CA wiring is per-`Service`, not a package global (go-xkms#951)

`pkg/api/grpc.Service` carries its own `ca any` and `caBundler CABundler`
fields (`service.go`), set via the instance methods `(*Service).SetCA` and
`(*Service).SetCABundler` (`service_ca.go`, `service_ca_bundle.go`) — the
same auxiliary-wiring pattern `SetSSHClient` already used. Before this fix,
`SetCA`/`SetCABundler` were package-level functions writing a single
process-wide global that no production composition root ever called, so
every CA RPC (`GetCACertificate`, `SignCSR`, `IssueCertificate`,
`RevokeCertificate`, `GenerateCRL`, `IsRevoked`, and the TCG CSR and
enrollment calls) answered `codes.Unavailable` over `unix://`, `grpc://` and
`grpcs://` regardless of whether a CA was configured. REST was unaffected —
`pkg/api/rest`'s `Config.CA` was always per-`Server`.

Composition roots wire `SetCA`/`SetCABundler` right after `NewService`,
under the same condition `pkg/server`'s `buildRESTConfig` uses for
`restConfig.CA` (a configured CA **and** a composed `XKMSService`):

- `unix.NewGRPCServer.Start` passes `unix.GRPCConfig.CA`/`CABundler` to
  `(*Service).SetCA`/`SetCABundler` (`pkg/api/unix/grpc_server.go:344`).
- `pkg/api/grpc`'s `NewServer` wires its `XKMSService` when
  `XKMSService.CA() != nil` (`pkg/api/grpc/server.go:98`).
- `pkg/apimodule.Module.keystore` (`module.go`) — the unified qrdb server's
  gRPC surface — wires the resolved `XKMSService` itself whenever
  `XKMSService.CA() != nil`, since the same object exposes both the
  transport-shaped CA methods and the `provider.CA` accessor.

A CA servicer (`x any`) is duck-typed against the transport-shaped method
sets in `service_ca.go`/`service_ca_tcg.go` (`grpcCAMethodCert`,
`grpcCAMethodSignCSR`, ...) exactly as before; only the storage location of
the configured value changed, from a package variable to a `Service` field.

Any other binary embedding `pkg/api/grpc.Service` directly (rather than
through `pkg/api/unix` or `pkg/apimodule`) must call the instance methods
`(*Service).SetCA` / `(*Service).SetCABundler` on the constructed `*Service`
before serving CA RPCs; the removed package-level `SetCA`/`GetCA`/
`SetCABundler`/`GetCABundler` have no replacement free functions.

**Fail-closed paths:** uninitialized CA; a CSR that fails policy; a revoked or
expired issuer; an attestation quote that does not verify; a TCG CSR whose
IDevID signature does not check; a TCG CSR with no EK certificate, with no
determinable TPM manufacturer code, or whose IDevID/IAK public area departs
from TCG Template H-0 or carries a foreign `authPolicy`; an EK certificate
that does not chain to a configured TPM-manufacturer trust anchor, lacks the
tcg-kp-EKCertificate extended key usage, or is presented with no trust
anchors configured at all (`ErrTCGEKCertUntrusted`). None of these fall back
to issuing.

## Configuration

CA configuration lives under the server config's CA section (`pkg/config`),
resolved into `ca.Identity` (`pkg/ca/config.go`). The settings that change
behaviour rather than naming:

- `DefaultKeyAlgorithm` / `DefaultSignatureAlgorithm` — what a request gets when
  it does not ask.
- `DefaultValidityPeriod` — days, applied when the request omits validity.
- `TCGConfig.TrustAnchors` (`MultiIdentityCAConfig.TCGConfig`, or the flat
  `CAConfig.TCGConfig`) — CA-wide, not per-identity: the
  `pkg/attestation/truststore.Config` naming the TPM-manufacturer root (and,
  concatenated into the same file, any issuing intermediate) certificates an
  endorsement key certificate must chain to before `IssueEKCertificate`'s
  sibling issuance paths (`SignTCGCSRIDevID`, `EnrollDevice`,
  `VerifyTCG_CSR_IDevIDBytes`) trust it. `NewFromMultiIdentityConfig`,
  `NewHierarchicalCA`, `NewParentCA` and `NewIntermediateCA` all carry it
  through from `Params.Config` / `MultiIdentityParams.Config` into the
  constructed `CA`; there is no separate wiring step.
- `IsAutoImportingIssuerCAs()` — whether the AIA walk runs automatically on
  import. Off means chains must be supplied.
- Multi-keystore identities — one CA name, several `{storeType, keyAlgorithm}`
  signing keys. See "Multi-keystore routing" below.

### Multi-keystore routing

Each key in an identity's `Keys` names its own store type, so one CA can sign
with a software key, a TPM key and an HSM key at once.

- The constructor takes a `BackendForStore`
  (`BackendForStoreFunc func(cn string, storeType types.StoreType) (xkms.Backend, error)`,
  `constructors.go:74`). It is required: without it construction fails with
  `ErrBackendForStoreRequired` (`errors.go:231`; checked at `ca.go:266` and
  `ca.go:934`).
- `buildKeystoreMap` (`ca.go:2112`) calls the factory once per distinct store
  type across the identity's keys and keeps the result in `keystoreMap`
  (`ca.go:309`). An empty store type means `types.StoreSoftware`
  (`ca.go:2130-2131`); a factory that returns a nil backend is
  `ErrKeyStoreRequired` (`ca.go:2141-2142`); a factory error is wrapped and
  fails construction.
- `resolveKeyBackend` (`ca.go:2088`) picks a key's backend by store type and
  answers `ErrKeyStoreRequired` for a store type with no backend.
- Only `Keys[0]` is bound to the CA certificate. The other keys are generated
  ahead of use by `initSecondaryKeys` (`ca.go:2158`). A secondary-key
  failure does not fail `Init`; it is kept (`ca.go:1098`) and readable from
  `(*CA).SecondaryKeyInitError()` (`ca.go:1005`).
- Per-store settings sit under the identity's `keystores` block
  (`Identity.Keystores`, `config.go:111`; `CAKeystoresConfig`,
  `config.go:203`):

  | Key | Type | Source |
  |---|---|---|
  | `keystores.software.password` | secret reference | `config.go:174` |
  | `keystores.tpm2.srk-handle` | uint32, e.g. `0x81000001` | `config.go:183` |
  | `keystores.tpm2.srk-auth` | KMS URI resolving to the SRK auth | `config.go:186` |
  | `keystores.pkcs11.pin` | secret reference | `config.go:195` |
  | `keystores.pkcs11.slot` | int | `config.go:196` |
  | `keystores.pkcs11.module` | module path | `config.go:197` |

  `password` and `pin` are `*types.SecretValue`: a reference string in YAML,
  sealed in memory once resolved. A key's own `KeyConfig.Password` wins; the
  software keystore password is the fallback for keys that set none
  (`config.go:764-769`).
- The SDK re-exports the config and factory types as
  `TrustedCAKeystoresConfig` and `TrustedCABackendForStoreFunc`
  (`sdk/go/ca.go:310`, `:329`).

### CA-backed server TLS

With `tls.enabled` and `tls.server_cn` set (`pkg/config/config.go:412`),
xkmsd issues its own TLS server certificate from its CA at boot
(`ensureTLSServerCert`, `pkg/server/server.go:3113`), adding
`tls.extra_sans` (`config.go:418`). Without `tls.ca_file`
(`config.go:408`) the bootstrap bundle is served from the CA itself
(`server.go:3905`); with it, from that file (`tlsCABundler`,
`pkg/server/ca_bundler.go:26`). The key list is in
[`../xkmsd-configuration/engineering.md`](../xkmsd-configuration/engineering.md).

The key is the version that is current in the key-version record
(`useCurrentTLSServerKey`): `tls.server_cn` itself, or `<server_cn>--v<n>` after
`RotateKey`. A `tls.server_cn` the record cannot hold, one with a slash for
example, counts as never rotated. The backend holds the certificate under that name; its subject and
its entry in the CA store stay `tls.server_cn`. The record is read once for each
issuance, so a running node follows a rotation at its next start only. The
replicated keystore of a cluster CA has no such record and stays on version 1.

A boot goes through these steps, all in `pkg/server/server.go`:

1. The stored certificate is kept when its names, its key and its validity
   period still fit. A certificate outside its validity period is issued again,
   also when it was found only after the sync from the CA store.
2. `checkTLSIssuance` asks whether the CA can issue. Under an offline root that
   has no issuer certificate yet, this issuance ends here with
   `ErrAwaitingIssuedCA`, and no TLS key has been made. The daemon goes on: it
   serves its bootstrap certificate, and `awaitIssuedTLSServerCert` tries again
   until the issuer certificate is there.
3. `claimTLSServerKey` makes the TLS key, or finds it with a record of this
   deployment. A key without a record is taken only with `custody: external`,
   and then before the certificate is issued.
4. The CA issues the certificate.
5. `checkTLSServerKey` loads the key again. Startup fails when it is not the
   key the certificate names, and the next boot issues a new certificate.

What a key service adds to this:

- AWS KMS: the TLS key must get its alias. When the alias is taken, the backend
  schedules the deletion of the key it just made and startup fails with
  `ErrKeyAlreadyExists`. When the deletion fails too, the error carries both
  causes and the ID of the key. The versions `RotateKey` makes of a TLS key need
  their alias too: without it the rotation fails, the version before it stays
  current and the new key is removed. Other keys may still go without an alias,
  with a warning in the log.
- AWS KMS: before the backend asks for a key that must get its alias, it stores
  an intent under `awskms/orphan/` in its key storage, and makes no key when it
  cannot. The intent is removed once the key has its alias and its record. The
  next create under the same name settles an intent that is still open: it
  deletes the unnamed key first, or fails. When the intent does not hold the key
  ID, because the process ended during the request, the backend looks for the
  key by the mark in its description, which needs `kms:ListKeys` and
  `kms:DescribeKey`. If no key has the mark, the request was never made. As KMS
  can list a new key late, this counts only once the intent is five minutes old;
  until then the create fails with `ErrKeyRetrievalFailed`.
- Azure Key Vault: a key of type `TLS` is used in the version its record names,
  not in the newest one. `RotateKey` moves the record to the new version. When
  another process rotated the key in the meantime, the record stays as that
  process wrote it and this rotation fails with `ErrMetadataStorage`; a key
  storage without guarded writes cannot detect this. A
  record without a version is refused with `ErrInvalidKeyID`, and a version that
  is gone with `ErrKeyRetrievalFailed`.
- Google Cloud KMS: the record names no version. Step 1 compares the key with a
  stored certificate before it keeps that one, and step 5 compares it with a
  newly issued one.

### SignCSR attestation gate

A `SignCSR` request that names an `attestation_format`
(`pkg/api/transport/types.go:1505`; `tpm2` or `yubikey-piv`) is checked
before signing (`pkg/xkms/servicer_ca.go:168`). With no attestation trust
anchors configured at all it fails with `ErrAttestationNotConfigured`, and
with none for the named format with `ErrAttestationFormatNotConfigured`
(`servicer_ca.go:55`, `:60`; returned at `:535`, `:539`). Neither falls back
to unattested issuance. See
[`../attestation-verifier/engineering.md`](../attestation-verifier/engineering.md).

REST routes for the CA group are gated by the `hasCA` predicate in
`pkg/api/rest/routes.go`; when no CA is configured, only the fallback
`GET /api/v1/ca/bundle` (the `noCA` variant) is registered.

## Persistence

- Certificates and chains: `pkg/certstore`, as go-qrdb DAO entities in the
  CA's own database, `certstore.DatabaseName` (`ca`). `certificates` holds
  one certificate's DER per `certstore.CertificateKey` (the Common Name, or
  the SPKI SHA-256 thumbprint of a subject-less certificate);
  `certificate_chains` holds a chain's DER, leaf first, under its leaf's
  key. Both are looked up by that natural key. `certstore.New` takes the DAO
  factory in `certstore.Config.DAOs` and refuses a factory that does not
  serve the database (`*dao.DatabaseUnavailableError`). A miss is a
  `*certstore.NotFoundError` that matches `ErrCertNotFound` /
  `ErrChainNotFound` and wraps the DAO's typed not-found error; any other
  failure is a `*certstore.StoreError` naming the operation.
- Serial and revocation records: through `go-qrdb/sdk/go`.
- CA signing keys: the keystore backend, never a file this package writes.
- Blobs — cross-signed certificates (`cross-signed/<issuer CN>/<subject CN>.pem`),
  distribution-point CRLs (`crls/distribution/<sha256(url)>.crl`) and
  attestation evidence (`attestation/...`, keyed by AK key attributes and
  blob type): the go-qrdb storage engine in `Params.ObjectStore`
  (`qrdbsdk.Storage`, `pkg/ca/ca.go:158`), whose backend is chosen by
  configuration. go-xkms never imports go-objstore. Layout and errors:
  `docs/datastore/engineering.md`, "CA blob storage".

The composition root opens the `ca` database and hands its factory to
`compose.BuildCA` (`CAParams.DAOs`): `xkmsd` through the shared datastore
(`pkg/server` `initializeCA`), a module host through `compose.Databases`,
and the `xkmsd init` ceremony's bootstrap CA through an in-memory factory.

Compatibility: certificate encodings are standards-defined and stable. The
store layout is internal. The move from the file/KV certificate adapter to
DAO entities carried no migration: certificates stored the old way are not
read.

### CRL persistence (#275)

`pkg/ca/crl_persistence.go`. `ca.revocationStore` — the sole persistence
medium, the same `storage.Backend` revocation records use, so a CRL artifact replicates under Raft exactly the way the
revocation state that produced it does. No separate storage wiring or server
config exists for it.

| key | value | written by |
|---|---|---|
| `revocations/<serial-decimal>.json` | `persistedRevocation{Serial, Reason, RevokedAt, DeletedKeys, LogPending, LogClaim, LogClaimUntil}` | `recordRevocation` (`Revoke`, `RevokeCert`) |
| `crl/<issuer-ski-hex>` | `persistedCRL{DER, Number, ThisUpdate, NextUpdate}` | `generateAndPersistCRL` (`GenerateCRL`, `CRL`, and the refresh-on-revoke hook in `recordRevocation`) |
| `cert-tenant/<serial-decimal>.json` | `persistedCertTenant{Serial, TenantID}` | `recordCertTenant`, called from every issuance path before the certificate is stored, and removed again when storing fails (go-xkms#1229) |

`recordRevocation` (`pkg/ca/ca_extensions.go:1189`) persists before it
caches (go-xkms#1131): it checks for a duplicate via `lookupRevocation` --
the map, then the store, failing closed on a store read fault -- then
writes the record with `putRevocationBlobIfAbsent`
(`pkg/ca/ca_extensions.go:1592`), and only caches the in-memory entry
(`cacheRevocation`) once that write actually lands. A store write failure
returns a typed `*errs.Joined` wrapping `ErrStorageError` and the
underlying cause, and leaves the map untouched, so a caller can retry
once the store recovers rather than have the retry rejected as a
duplicate of a write that never persisted. The write uses `PutIfAbsent`,
`storage.Backend`'s unconditional create-if-absent primitive (not the
optional `CompareAndSwapper`/`CompareAndDeleter` capabilities) --
replicated backends (every `go-qrdb`-backed `Backend` this package runs
against) make it a linearizable cross-node compare-and-swap keyed on "no
record exists yet" (`pkg/storage/qrdb/backend_putifabsent.go:61`), so two
nodes racing to revoke the same serial can both attempt the write but
only one succeeds; the loser observes `stored=false` and returns
`ErrAlreadyRevoked` wrapped in `*errs.Detail` naming the winner's
original reason and time (`alreadyRevokedError`,
`pkg/ca/ca_extensions.go:1576`), read back through the same
`lookupRevocation` path, instead of silently overwriting it.

The CRL key is the issuing certificate's Subject Key Identifier, hex-encoded
— not its CN — because `crypto/x509.CreateRevocationList` requires the
issuer to have one, `x509.CreateCertificate` always populates it for a CA
template, and keying by SKI survives a CA renaming its subject and
disambiguates a root's CRL from an intermediate's when a `CA` instance holds
both.

Read path (`CA.CRL`): `certstore.compositeCertStore`'s `GetCRL` in-memory
cache first (a per-process hot path, keyed by issuer CN, warmed by
`StoreCRL` after every regeneration on that instance) → the persisted `crl/`
row → regenerate via `generateAndPersistCRL` when neither has a
not-yet-stale entry. `GenerateCRL` always calls `generateAndPersistCRL`
directly, skipping both freshness checks.

### CA reload / restart persistence (go-xkms#793)

`compose.BuildCA`, which `pkg/server`'s `initializeCA` calls, runs
`trustedCA.Load` on every start (`pkg/compose/builders.go:555`) and falls
through to `trustedCA.Init` only when `errors.Is(loadErr, ca.ErrCertificateNotFound)`
— the one condition that legitimately means "this data directory has never
held a CA": the store holds no root certificate, no other configured
certificate and no unpinned root key. A store that holds only part of the CA is
`ErrCAIncomplete`. Under an offline root, `ErrAwaitingIssuedCA` from `Load` or
`Init` is not a failed start: the CA is returned and refuses issuance until
`xkmsctl ca import` brings the certificates. Any other `Load` failure — a corrupt or
unreadable persisted certificate (`wrapCertLookupError` classifies this),
an unavailable keystore backend, a `KeyAttributes` validation defect — is
returned as `*compose.CAOperationError{Operation: "load existing CA"}`,
wrapped in `*server.ErrCAInit{Operation: "build CA"}`,
and fails server startup closed. `Init` is never called over existing,
merely-damaged state.

Before this fix, `initializeCA` treated *any* `Load` error identically to
"never initialized", and `Load` itself resolved a root or intermediate
identity's key attributes via the bare `Identity.ToKeyAttributes` — which,
unlike `Init`'s `getCAKeyAttributes`, never defaults `KeyType` to
`KeyTypeCA`. An identity whose `KeyConfig` left `key-type` unset (or set it
under the YAML field `key_type`, which the struct tag does not bind) failed
`Load` with a `KeyAttributes.Validate` error — never a not-found — on every
restart, and `initializeCA` silently re-ran `Init`, minting a new
self-signed root certificate (new serial, new validity window; the key
itself was often reused because `getOrGenerateCAKey` is get-or-generate) on
every `xkmsd` start over the same data directory. This invalidated every
certificate issued from the previous root and every client's pin to it.

**The contract going forward:** an identity's key attributes must resolve
identically across `Init` and `Load` (`getCAKeyAttributes`, not
`ToKeyAttributes`, in both), and only `ErrCertificateNotFound` -- itself
gated on the underlying cause being the DAO's typed not-found, not any
`certStore.GetCertificate` failure -- authorizes `initializeCA` to
(re-)initialize.

#### An endorsement intermediate whose key is stored without a certificate

A hierarchy whose configuration gains the TPM endorsement intermediate gets
it on the next `Load`: `provisionEndorsementIssuer` stores the key, then the
certificate. When a step after the key fails (the serial, the issuance log,
the audit write or the certificate store), `Load` returns that error and
deletes the key it created, so the next start provisions again. It never
deletes a key that was stored before the call.

A process killed between the two writes cannot clean up. The next `Load`
finds a key without a certificate and returns `ErrCAIncomplete`, because the
stores look the same as those of an established intermediate that lost its
certificate, and that one is never re-issued. The operator decides which case
it is:

- **The first provisioning was interrupted.** The endorsement intermediate
  was only just added to the configuration and no start has succeeded since.
  Its key never certified anything: remove that key from its key backend and
  start again.
- **The intermediate was in use.** A start with it has succeeded before.
  Restore its certificate from a backup. Do not remove the key: EK
  certificates it signed would no longer chain to a CA this node holds.

`Load` holds the same per-root lock as `Init`, so two instances in one process
never see each other's half-finished provisioning. Processes that share the
stores can: the second returns `ErrCAIncomplete` while the first is between
its two writes, and starts normally once the certificate is stored.

### Issued-key persistence (#751)

`pkg/ca/ca_extensions.go`. A third sibling of `revocations/` and `crl/` in
the same `ca.revocationStore`, written once per certificate whose key the CA
itself generated or resolved:

| key | value | written by |
|---|---|---|
| `issued-keys/<serial-decimal>.json` | `persistedIssuedKey{Serial, CN, TenantID, Partition, Backend, StoreType, KeyType, KeyAlgorithm, ECCCurve, RSAKeySize, CallerManaged, PublicKey, Pending}` | `writeIssuedKeyRecord` (`IssueCertificateWithProfile`, and `SignCSR` with `BoundKey`), in the publication step, before the certificate is stored |

Why this exists: a certificate's `Subject.CommonName` and
`PublicKeyAlgorithm` are not enough to reconstruct a `types.KeyAttributes`
that `types.KeyAttributes.Validate` accepts (`StoreType` and `KeyType` are
also required) or that names the same key ID generation stored it under
(`KeyAttributes.ID`, which also folds in `Partition` and `TenantID` when
set). `PublicKey` is the SHA-256 of the certified SubjectPublicKeyInfo: a
certificate of another generation of a key rotated under the same attributes
is no user of the key stored now. `RevokeCert`'s `DeleteKeys` option reads this record back
(`readIssuedKeyRecord`) instead of guessing, and deletes the record
itself (`deleteIssuedKeyRecord`) once the key is gone.

The CA-held record is written only when `CertificateRequest.Signer == nil` —
i.e. `CreateCSR` generated or fetched the key through `ca.keyStore` for this
request. `SignCSR` (the caller-supplied-CSR path) never calls it, because
the CA never holds that key. A `SignCSR` with `BoundKey` writes the record
marked `CallerManaged` instead: the certificate
counts as a user of the key, so another certificate's cleanup keeps the key,
but revoking it with `DeleteKeys` drops the record and never deletes the
caller's key. Cleanup deletes a CA-held key only after reading the stored
key's public key and matching it to the revoked certificate; a key replaced
under the same attributes since, or one it cannot open (password-protected),
is kept. Keys of the software store are compared by `KeyAttributes.ID`;
keys of every other backend by common name, the identity those backends
(GCP KMS within its key ring) address a key by. `readIssuedKeyRecord` returns `(nil, nil)` — not an error — when no record exists, which is both the CSR-signed
case and a certificate issued before this recording existed;
`RevokeCert(DeleteKeys: true)` treats that as a no-op key deletion, logs it,
and still deletes the certificate from `certStore`.

A real failure at any cleanup step (`keyStore.DeleteKey`,
`deleteIssuedKeyRecord`, `certStore.DeleteCertificate`) is wrapped in a
typed error and joined with `errors.Join` into `RevokeCert`'s return rather
than discarded; the revocation record itself is already durable by the time
cleanup runs, so a cleanup failure never leaves a certificate un-revoked
(go-xkms#687, go-xkms#751). `RevokeCert` does not call
`keyStore.DeleteCert`: the keystore's own certificate side is never
populated for issued certificates — only `ImportCertificate` /
`ImportCertificatePEM` call `keyStore.SaveCert`, and only best-effort — so
`certStore` is the sole authoritative certificate store this method cleans
up.

### Hardware certificate storage — `pkg/storage/hardware`

A PKCS#11 token or a TPM can hold certificates as well as keys.
`HardwareCertStorage` (`pkg/storage/hardware/interface.go:26`) is the
contract for that: the certificate and chain record methods, plus
`GetCapacity`, `SupportsChains`, `IsHardwareBacked` and `Compact`.

**Modes.** `CertStorageMode` is `external` (the default), `hardware` or
`hybrid` (`interface.go:92`). The PKCS#11 backend applies a mode through
`CreateCertificateStorage` (`pkg/backend/pkcs11/cert_config.go:78`, build tag
`pkcs11`):

- `external` returns the caller's `storage.Backend` unchanged.
- `hardware` wraps the token store in a `HardwareBackendAdapter`.
- `hybrid` wraps a `HybridCertStorage` of the token and the external backend.

`Validate` requires an external backend for `external` and `hybrid`, and
`EnableHardwareStorage` for `hardware` and `hybrid` (`cert_config.go:45`).
On a YubiKey PIV token the store elevates to the SO session, authenticated
with the management key, for deletes (`cert_config.go:130`). The errors are
`ErrSOSessionRequired` when no SO PIN is set and
`ErrDeleteNotSupportedOnToken` when the token ignores `C_DestroyObject`
(`errors.go:94`, `:86`). No TPM2 backend constructor applies a mode. The TPM
store is built directly with `NewTPM2CertStorage`, and `pkg/pivcert/tpm2`
wraps any `HardwareCertStorage` (`pkg/pivcert/tpm2/tpm2.go:157`).

**Hybrid behavior** (`hybrid_cert_storage.go`):

- `SaveCert` writes to hardware first (`:369`). It falls back to external
  storage only on a capacity or hardware error (`IsCapacityError`,
  `IsHardwareError`, `errors.go:99`, `:107`); any other hardware error is
  returned as is.
- `GetCert` falls back to external storage on not-found or a hardware error
  (`:418`).
- `ListCerts` merges and deduplicates the IDs from both sides, and fails only
  when both sides fail (`:618`).
- Deletes go to both sides. A delete reports `storage.ErrNotFound` only when
  neither side held the record, and reports a failure from either side
  (`combineDeleteResults`, `:482`).

**Records per ID.** A certificate and its chain share an ID but are separate
records, each with its own delete. `HardwareBackendAdapter` routes
`certs/{id}-chain.pem` to `DeleteCertChain` and `certs/{id}.pem` to
`DeleteCert`, and refuses any other key shape (`backend_adapter.go:159`). On
PKCS#11, chain members are objects with `CKA_ID = <id>-chain-<n>`
(`chain_member.go:18`). An ID shaped `<id>-chain` or `<id>-chain-<n>` is
refused as a certificate ID on every store with `ErrIDReservedForChain`
(`errors.go:49`; `chain_member.go:60`). The adapter implements `PutIfAbsent`
(`backend_adapter_putifabsent.go:32`) but not `storage.CompareAndDeleter`. A
token or NV index has other writers, so a guard checked in this process would
not be checked where the hardware's writes serialize. A test pins this
(`backend_adapter_record_scope_test.go:36`).

**TPM2 NV layout** (`tpm2_cert_storage.go`):

- Each ID has its own NV index: the base (default `0x01800000`) plus an
  xxhash64 of the ID modulo `0x00400000` (`:565`, `:46`).
- A base outside `0x01000000`–`0x01BFFFFF` is refused (`:145`).
- Each record is `"XKC1"`, a big-endian 16-bit ID length, the ID, then the
  PEM payload (`:74`). Storing the ID is what lets `ListCerts` return IDs
  that `GetCert` accepts.
- The index holds whichever of `SaveCert` and `SaveCertChain` wrote last.
  Chain blocks carry the PEM header `Record: chain` (`:614`), and each method
  treats a record of the other kind as absent (`interface.go:35`).
- `Compact` returns `ErrNotSupported` (`:559`).
- Every operation holds one mutex, reads included, because the TPM transport
  carries one command at a time (`:56`).

## Test strategy

- **Unit** — `pkg/ca` carries the repo's densest suite: `ca_core_test.go`,
  `issuance_test.go`, `csr_test.go`, `cross_signing_test.go`, `hybrid_test.go`,
  `certpolicy_test.go`, `bundle_test.go`, `attestation_test.go`,
  `interface_contract_test.go` (the conformance test for `TrustedCA`), plus
  `multi_keystore_test.go`, `multi_keystore_pkcs11_test.go` (build tag
  `pkcs11`: a secondary key lands in SoftHSM) and
  `multi_keystore_tpm2_sim_test.go` (build tag `tpm_simulator`: a TPM key as
  secondary and as the primary that self-signs the CA certificate).
  CRL persistence:
  `crl_persistence_test.go` (round trip across independent `*CA` instances
  sharing a backend, refresh-on-revoke, regenerate-on-read past/before
  `NextUpdate` via an injected `Clock`, force-regenerate),
  `ocsp_revocationstore_test.go` (the OCSP cold-path fix),
  `revocation_cluster_test.go` (#1116: two `*CA` instances over one shared
  in-memory revocation store — a revocation on A enforced by B's
  `IsRevoked`, `Verify`, `VerifyPeerCertificate` and CRL — plus store-fault
  and corrupt-record injection proving `IsRevoked`, OCSP, CRL listing, CRL
  numbering, `Load` and `VerifyPeerCertificate` each fail closed),
  `revocation_race_1131_test.go` (#1131, reusing that harness: a failed
  `PutIfAbsent` leaves the in-memory map untouched and a retry after the
  store recovers persists; two `*CA` instances racing to revoke the same
  serial leave the loser with `ErrAlreadyRevoked` and the winner's reason
  and time still on record; a store read fault during the duplicate check
  fails closed before any write is attempted), and
  `revoke_delete_keys_test.go` (`RevokeCert(DeleteKeys)`: server-generated
  key + certificate deleted and subsequently not found, CSR-signed no-op,
  injected keystore/revocation-store failure propagation, and the
  `recordIssuedKey`/`resolveIssuedKeyAttributes`/`deleteIssuedKeyRecord`
  helpers directly). EK chain trust:
  `tcg_ek_trust_test.go` — real generated root/intermediate/leaf chains
  covering a trusted root, a trusted configured intermediate, a
  request-supplied intermediate, an unknown root, a missing
  tcg-kp-EKCertificate EKU, an expired leaf, no anchors configured, and the
  critical-directory-name-only-SAN quirk; `tcg_iak_certstore_test.go`'s
  `enrollSoftwareDevice` fixture configures a trust anchor per test so the
  full `SignTCGCSRIDevID` path exercises the real check rather than a mock.
  CA reload persistence (go-xkms#793): `ca_reload_793_test.go` — `Load`
  succeeds over the same durable state `Init` wrote when the identity's
  `KeyConfig` never set `key-type`, an uninitialized store fails `Load` with
  `ErrCertificateNotFound`, and a corrupt persisted root certificate fails
  `Load` with a distinct error that does not satisfy
  `errors.Is(_, ErrCertificateNotFound)`.
  Chain import: `aia_import_test.go` serves real generated chains from an
  httptest repository — a full walk at the depth limit imports every issuer;
  one issuer deeper is refused after exactly five fetches; a
  self-referencing AIA URL is refused as a loop; a certificate that did not
  sign the child is refused and not stored; a loopback repository is
  refused by the production client without receiving a request; an
  oversized or unparseable response is refused. `pki_fetch_test.go` covers
  the scheme filter, the body cap at and over the limit, a hostname
  resolving to loopback, the metadata address, redirect loops and redirects
  to a non-http scheme, and the CRL importer's private-address, oversized
  and `ldap://` refusals; the reserved-address classification itself is
  `pkg/netguard`'s (`reserved_test.go`, `dial_test.go`, `transport_test.go`).
- **End to end** — `pkg/ca/issuance_e2e_test.go`.
- **Integration** — `test/integration/certstore`, `test/integration/acme-tpm`,
  `test/integration/cluster` (CA key custody across nodes). `pkg/server`
  carries the `initializeCA` end of the go-xkms#793 contract over the
  embedded qrdb storage backend: `server_ca_reload_793_test.go` —
  `TestInitializeCA_QRDB_ReloadsPersistedCAAcrossRestarts` (a second `New()`
  over the same data directory loads the persisted CA -- same serial, same
  SPKI -- instead of re-initializing) and
  `TestInitializeCA_QRDB_CorruptPersistedCertificateFailsClosed` (a damaged
  persisted certificate fails startup with `*server.ErrCAInit` instead of
  being silently replaced).
- **Parity** — `CommandDefinition` entries exist for `ca-bundle`,
  `ca-certificate`, `ca-crl`, `ca-issue`, `ca-revoke`, `ca-sign-csr`,
  `ca-sign-csr-document-signing`, `ca-sign-csr-tls-peer`, `ca-status`,
  `cert-get`, `cert-list`, `tls-get`,
  `tls-cert-save`, `tls-chain-save`, `tls-cert-delete`.

### CA continuity across a wipe

`test/integration/cacontinuity` proves the `ca-continuity` row. Each case
starts a real `xkmsd`, keeps its trust file, issues a leaf, deletes the data
directory and starts `xkmsd` again from the same configuration, now with
`ca.expected-root-spki` set to the first root (`proveContinuity`). The case
passes when:

- a client with the old trust file accepts the new REST and gRPC certificates;
- the old leaf verifies against the root the new server publishes;
- the root key is the same. With the offline root, every intermediate key is
  also new, so the wipe really happened.

| Test | Root key held in |
|---|---|
| `TestSoftHSMRootSurvivesWipe` | a SoftHSM token (`pkcs11`) |
| `TestTPMRootSurvivesWipe` | a persistent handle of an swtpm (`tpm2`) |
| `TestAWSKMSRootSurvivesWipe` | an AWS KMS emulator (`awskms`, `custody: external`) |
| `TestOfflineRootSurvivesWipe` | the test process; `xkmsd` has the certificate only |
| `TestPinnedSoftwareRootRefusesToStart` | the data directory: the pinned server must refuse to start |

Run it with `make integration-test-ca-continuity`; CI runs it in integration
shard 8. A case whose service is missing fails and names the variable it needs.
The target stops before the suite when it cannot remove what an earlier run left.

The cluster CA has its own custody choice (`pkg/trust/clusterca`,
`clusterStrategyDeps` in `pkg/server/cluster_ca_strategy.go`), and this suite
does not cover it. The `hsm` strategy signs through the configured `pkcs11`
backend, and `tpm-kek` wraps the replicated key under a seed sealed to each
node's TPM, not at a persistent handle. No cluster strategy reaches AWS KMS or
an offline root; the default, `barrier`, keeps the key in the replicated store.

### Overlay profile tests

`pkg/ca/profile_ipsec_svid_test.go`, `name_constraints_test.go` and
`attestation_evidence_test.go` cover the following, and
`sdk/go/ca_overlay_profiles_test.go` repeats the end-to-end flow through the
SDK names only:

- issuance under subordinates constrained to an IPv4 /24, an IPv6 /64 and a
  trust domain, with full `x509.Verify` of each leaf;
- that a CSR's own names, subject and evidence extension are ignored;
- every refusal: missing names, foreign names, tenant SPIFFE options,
  lifetime, key type and evidence encoding;
- agreement between the pre-sign constraint check and `crypto/x509` path
  validation.

## Observability

Issuance and revocation emit audit records through `pkg/audit`
(see [`../audit-log/`](../audit-log/engineering.md)); every request carries a
correlation ID. Issuance, revocation and CRL generation are counted as the
operations `issue_cert`, `revoke_cert` and `generate_crl` in `pkg/metrics`.
