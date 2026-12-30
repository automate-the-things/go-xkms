# Image Signing — Engineering Contract

> **Status: NORMATIVE** · Feature: `image-signing` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface

The caller-facing `pkg/image` names are re-exported from `sdk/go/image.go`
under an `Image` prefix: `image.Signer` is `xkms.ImageSigner`, `image.NewVerifier` is
`xkms.NewImageVerifier`, and `image.ErrNoValidAttestation` is
`xkms.ErrImageNoValidAttestation`. The exceptions are `RFC3161Client`,
`PredicateTypeCosign`, `NewRFC3161Client` and `RequestCodeSigningCertificate`,
which keep their names, and `VerifyTimestamp`, which becomes
`VerifyRFC3161Timestamp`. `pkg/ca/tlog`'s `Appender`, the type of
`SignerConfig.Log`, is `xkms.ImageLogAppender`, and `image.ErrLogRequired`
is `xkms.ErrImageLogRequired`. Type aliases and `var` assignments keep the SDK
values identical to the package values, so `errors.Is` matches across the
boundary. The SDK does not re-export the DSSE and OCI wire types and media
types, the registry defaults, `ErrRepositoryMismatch` or
`UnsupportedRSAKeyError`.

### Signing — `pkg/image/signer.go`

```go
type SignerConfig struct {
	Signer          crypto.Signer       // a TPM, PKCS#11 or cloud KMS key
	Certificate     *x509.Certificate   // Signer's code-signing certificate
	Chain           []*x509.Certificate // issuer chain up to and including the root
	Registry        RegistryClient
	Timestamper     Timestamper         // optional
	Log             tlog.Appender       // required: receives the image-signed entry
	TransparencyLog TransparencyLog     // optional; nil means no append

	OperatorPolicy, TenantPolicy *cryptoagility.Policy // optional; nil limits nothing
}

type TransparencyLog interface {
	Append(ctx context.Context, digest string, attestation *Attestation) error
}

func NewSigner(cfg *SignerConfig) (*Signer, error)
func (s *Signer) SignImage(ctx context.Context, ref string, opts *SignOptions) (*SignResult, error)

type SignOptions struct {
	PredicateType string          // PredicateTypeCosign when empty
	Predicate     json.RawMessage // may be empty only for PredicateTypeCosign
}

type CertificateIssuer interface {
	SignCSR(ctx context.Context, csrPEM []byte, opts *ca.SignOptions) (*x509.Certificate, error)
}

func RequestCodeSigningCertificate(ctx context.Context, issuer CertificateIssuer,
	signer crypto.Signer, tenantID, commonName string) (*x509.Certificate, error)
```

`SignerConfig` is at `:41`, `NewSigner` at `:152`, `SignImage` at `:210`,
`CertificateIssuer` at `:145` and `RequestCodeSigningCertificate` at `:324`.
`*ca.CA` (`TrustedCA`) satisfies `CertificateIssuer`; `sdk/go/image_test.go`
proves it at compile time. `SignResult` (`:128`) carries the image digest, the
envelope, the timestamp and the `PushResult`.

`SignerConfig.Signer` must be a KMS `crypto.Signer` (TPM, PKCS#11 or cloud)
that keeps its private key out of the process. The key's provenance comes
from the backend that holds it, not from the signer's concrete type: the
signer must be a `KMSSigner`, whose `KMSKey` returns the backend's proof (a
`kmsprovenance.Key`) of the store and the backend's own signer. `pkg/image`
signs through that signer, and the store must be a TPM, PKCS#11 or cloud KMS store (`IsKMSStore`:
`tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`). `NewSigner` and
`RequestCodeSigningCertificate` refuse any other signer with
`ErrSoftwareKey` before any other check: an in-memory private key (what
parsing a key file yields) or a wrapper of one, such as `pkg/signing`'s,
names no store, and a key of the software backend names `software`;
`RequestCodeSigningCertificate` sends no CSR to the issuer
(`checkKMSSigner`). The signers the TPM, PKCS#11, AWS KMS, GCP KMS and
Azure Key Vault backends return (`Backend.Signer`) are `KMSSigner`s naming
their own store, so they sign as they are, with no wrapper.
`XKMSService.RepositorySigner`'s signer reports the store type of the
registered backend holding the repository key (`Backend.Type`), and refuses
to sign once a backend of another store is registered under that name, so
`NewRepositorySigner` refuses a repository key the software backend holds.
`sdk/go`'s `XKMSSigner` reports the store type the server gives for its
backend (`GetBackend`), or `unknown`, which is refused, when the server
does not give it or the client is not one of the SDK's own transports. It binds that store to every sign request
(`SignRequest.KeyStore`, on every transport): `XKMSService.Sign` refuses
with `ErrKeyStoreChanged` once the backend name resolves to another kind of
store, so a retained signer admitted as a KMS key never signs in software
after a software backend is registered under the name.

`SignerConfig.Log` is required: `NewSigner`, `NewRepositorySigner` and the
SDK's `NewImageSigner` and `NewRepositoryImageSigner` refuse a nil `Log`
with `ErrLogRequired`, and `NewRepositorySigner` refuses it before it asks
for the repository's key. A signer therefore never signs an image without
logging it.

`NewRepositorySigner` (`pkg/image/repository_signer.go:22`) signs with the
key its `RepositorySigners` returns for the repository, unless the
configuration sets a `Signer`. A signer built from the repository's key signs
images of that repository only: `SignImage` refuses any other with
`ErrRepositoryMismatch`. An RSA repository key whose backend does not sign
PKCS#1 v1.5 over SHA-256 is refused with `UnsupportedRSAKeyError`, which
matches `ErrUnsupportedKey`.

`SignImage` resolves the image digest, signs the DSSE envelope and adds the
RFC 3161 timestamp when a `Timestamper` is set. It then appends an
`image-signed` entry (image digest, SHA-256 of the envelope, SHA-256 of the
signing certificate) to `SignerConfig.Log`'s `image-signing` log, before
anything is pushed. A failed append fails the call with a
`*tlog.AppendError` and nothing reaches the registry: no blob, manifest,
cosign tag or referrer. A node log whose CA key cannot sign the log's heads
(any key but Ed25519 and ECDSA P-256) fails the append the same way, with a
`*tlog.UnsupportedKeyError` as the cause (`tlog.Required`). After that, when
`SignerConfig.TransparencyLog` is set, `SignImage` calls its `Append` once with the
resolved digest and the finished `Attestation`, before the push. An `Append`
error stops `SignImage` with `ErrTransparencyLogFailed`, joined with the
cause, and nothing is pushed. A nil `TransparencyLog` means no append. This
repository ships no implementation of the `TransparencyLog` interface. The
separate, required field `SignerConfig.Log` takes a `tlog.Appender`, for
example `tlog.NodeAppender` (`pkg/ca/tlog/node_appender.go:55`).

### Verification — `pkg/image/verifier.go`

```go
type RootStore[P ~string] interface {
	CertificatesByPurpose(purpose P) ([]*x509.Certificate, error)
}

type VerifierConfig[P ~string] struct {
	Registry         RegistryClient
	Roots            RootStore[P]
	Purpose          P              // selects the image-signer roots
	Revocations      RevocationSource // required; *ca.CA implements it
	PredicateType    string         // any type when empty
	TimestampRoots   *x509.CertPool // verifies timestamps when set
	RequireTimestamp bool           // needs TimestampRoots
	SigningKeys      SigningKeyResolver // optional; the key that signs each repository

	OperatorPolicy, TenantPolicy *cryptoagility.Policy // optional; nil limits nothing
}

type SigningKeyResolver interface {
	SigningKey(ctx context.Context, repository string) (crypto.PublicKey, error)
}

type RevocationSource interface {
	RevokedAt(ctx context.Context, certificate *x509.Certificate) (time.Time, bool, error)
}

func NewVerifier[P ~string](cfg *VerifierConfig[P]) (*Verifier, error)
func (v *Verifier) VerifyImage(ctx context.Context, ref string) (*VerificationResult, error)
```

`RootStore` is at `:32`, `RevocationSource` at `:42`, `VerifierConfig` at `:47`,
`NewVerifier` at `:131` and `VerifyImage` at `:196`. `RootStore` is generic
over the purpose type, so a trust-roots store whose purpose is a named string
type fits without an adapter. In the SDK, `NewImageVerifier` is a generic function
(`sdk/go/image.go:185`) because a generic function cannot be assigned to a
`var`. `VerificationResult` (`:116`) carries the digest, the statement, the
signing certificate and the verified timestamp, if any.

`(*ca.CA).RevokedAt` (`pkg/ca/ca_extensions.go`) answers for the certificates
that CA issued, from the store its cluster shares. It looks a certificate up by
serial and reports one of another CA as not revoked, so the roots of a verifier
that uses it are that CA's.

When `SigningKeys` is set, an attestation whose certificate carries another
key than the one resolved for the repository is refused with
`ErrSigningKeyMismatch`. The certificate must still chain to `Roots`.

### Registry — `pkg/image/registry.go`

```go
type RegistryClient interface {
	Resolve(ctx context.Context, ref *Reference) (*Descriptor, error)
	PushAttestation(ctx context.Context, ref *Reference, subject *Descriptor, att *Attestation) (*PushResult, error)
	Attestations(ctx context.Context, ref *Reference) ([]*Attestation, error)
	Close() error
}

func NewRegistryClient(opts *RegistryOptions) (RegistryClient, error)
```

`RegistryClient` is at `:85` and `NewRegistryClient` at `:209`. `PushResult`
(`:142`) reports the referrer descriptor and `ReferrerIndexed`, which is true
when the registry answered with an `OCI-Subject` header. It also reports the
`.att` tag written.

### Timestamps — `pkg/image/timestamp.go`

```go
type Timestamper interface {
	Timestamp(ctx context.Context, data []byte) ([]byte, error)
}

func NewRFC3161Client(tsaURL string, httpClient *http.Client) (*RFC3161Client, error)
func VerifyTimestamp(response, data []byte, roots *x509.CertPool) (*TimestampInfo, error)
```

`Timestamper` is at `:118`, `NewRFC3161Client` at `:286` and `VerifyTimestamp`
at `:368`. The request imprint is SHA-256 with a 64-bit nonce. The response
must cover the data and echo the nonce (`:303`). A token whose accuracy is
negative, or has millis or micros outside 1 to 999, is refused with
`ErrInvalidTimestamp`.

### References and attestations

- `ParseReference` (`pkg/image/reference.go:73`) parses a reference into a
  `Reference` (`:55`) holding the registry, repository, tag and digest. The
  registry defaults to `docker.io`. `AttestationTag` (`:182`) derives
  `sha256-<hex>.att`.
- `Attestation` (`pkg/image/oci.go:130`) holds the envelope, the predicate
  type, the PEM certificate and chain, and the DER `TimeStampResp`. Each is
  stored as a layer and its cosign annotations (`pkg/image/oci.go:157`).

### Signature verify — `pkg/signing/verify.go:42`

```go
func Verify(publicKey crypto.PublicKey, hash crypto.Hash, digest, signature []byte) error
```

For an RSA key this is PKCS#1 v1.5 over a SHA-256, SHA-384 or SHA-512
digest. For an ML-DSA key `digest` is the message itself, `hash` is zero and
the context is empty. Both run through `types.SimpleVerifier`. The SDK name is `xkms.VerifySignature`
(`sdk/go/crypto.go:93`).

## Invariants

- **The key never leaves the KMS.** `SignerConfig.Signer` is a
  `crypto.Signer`; `pkg/image` takes no key material, and refuses with
  `ErrSoftwareKey` every signer that is not a `KMSSigner` naming a TPM,
  PKCS#11 or cloud KMS store, a software private key and the software
  backend's keys included.
  `RequestCodeSigningCertificate` sends only a CSR, under
  `ca.ProfileNameCodeSigning` and the caller's tenant, which `TrustedCA`
  stamps as the certificate's first OU and refuses when empty
  (`ca.ErrTenantRequired`, also returned before any CSR when `tenantID` is
  blank).
- **The certificate is checked before every use.** `NewSigner` refuses a
  certificate that does not match the signer's key, lacks the codeSigning EKU
  or digitalSignature usage, or is outside its validity period
  (`pkg/image/signer.go:415`). `RequestCodeSigningCertificate` checks the
  issued certificate the same way, and `SignImage` re-checks validity on
  every call.
- **The signed digest is the resolved digest.** `SignImage` signs the digest
  the registry resolved and pushes to the reference pinned by that digest. A
  reference that carries a digest must match the manifest bytes
  (`pkg/image/registry.go:278`).
- **Every push writes both forms.** The referrer is written first, then the
  `.att` tag. The tag manifest is read and appended to before the referrer is
  written, so a tag that does not decode fails the push with no manifest
  written, and earlier attestations survive (`pkg/image/oci.go:221`).
- **A repeated tag write starts from a new read.** A write of the `.att` tag
  that ends in a 5xx or a transport error may have reached the registry, and
  another signer may have added a layer since. The client never sends that
  manifest again: it reads the tag, is done when the tag holds its layer, and
  otherwise adds the layer to what the tag holds now and writes that, up to
  `MaxRetries` times (`pushTag`, `pkg/image/registry.go`). The referrer is
  written once, not once per repeat.
- **Two signers whose pushes cross can still lose a tag entry.** The
  read-modify-write of the tag is not atomic: when another signer writes the
  tag between this client's read and its write, that write replaces the other
  signer's, and neither sees an error. The distribution API has no conditional
  write that every registry supports. Both referrers remain, so a registry
  with the referrers API still serves both attestations; one without it
  serves only what the tag holds. Push the attestations of one image one
  after the other where that matters.
- **Verification fails closed.** Every attestation is checked in full; the
  first that passes is returned. When none passes, `ErrNoValidAttestation`
  joins every failure (`pkg/image/verifier.go:196`). A layer whose timestamp
  annotation does not decode fails alone: `Attestations` returns it with
  `Attestation.Invalid` naming the layer, and the verifier refuses it and
  goes on to the next (`attestationFromLayer`, `pkg/image/oci.go`). The check order is the
  certificate, its key against `SigningKeys`, the envelope signature, the
  statement subject, the predicate type, the timestamp, the chain at `genTime`,
  or at the current time when no timestamp verifies, and then the revocation of
  the signing certificate (`pkg/image/verifier.go:253`).
- **A revoked signer signs nothing after its revocation.** `NewVerifier`
  refuses a configuration with no `Revocations`, or with a nil pointer there. An attestation whose signing
  certificate is revoked is refused with `*SignerRevokedError` unless its
  verified timestamp is from before the revocation. Without a verified
  timestamp nothing proves when it was signed, so it is refused. A `genTime`
  usually has whole seconds, so a timestamp from the second of the revocation
  is refused too. A token that states an accuracy allows a signature as late as
  `genTime` plus that accuracy, and this latest time is the one that must be
  before the second of the revocation. A source that cannot be read refuses the attestation; it is
  never taken as "not revoked" (`checkRevocation`,
  `pkg/image/verifier.go:320`). Only the signing certificate is looked up, not
  the intermediates above it.
- **The chain annotation grants no trust.** It only supplies intermediates.
  Roots come from `RootStore` alone, fetched on each `VerifyImage`
  (`pkg/image/verifier.go:175`).
- **Credentials stay with the registry host.** A blob upload redirected to
  another host is sent without credentials, and a non-HTTPS upload location
  is refused (`pkg/image/registry.go:673`, `:719`). Every registry and
  token-realm request follows redirects only to HTTPS, at most 10 of them,
  and drops its `Authorization` header on a redirect to another host; any
  other redirect fails with `ErrRedirectRefused`, unretried, before it is
  followed (`checkRedirect`, `pkg/image/registry.go`).
- **Bearer challenges are followed once.** Without `Auth.Token`, a 401 that
  carries `WWW-Authenticate: Bearer` makes the client fetch a token from the
  challenge's realm with its `service` and `scope`, sending the basic
  credentials if any, and repeat the request once with it. The realm must be
  HTTPS. The token is kept per registry host and sent first afterwards
  (`pkg/image/registry.go`, `pkg/image/registry_token.go`).
- **The password stays sealed.** `Auth.Password` is a caller-owned
  `*secure.Secret`. Each request that carries basic credentials opens it,
  builds the header from a `username:password` copy that is wiped at once,
  and destroys the opened buffer; the client never destroys the Secret
  itself (`pkg/image/registry.go:902`).
- **Concurrency.** `Signer` and `Verifier` hold no mutable state after
  construction; the registry client's only state is its token cache, a
  `sync.Map`. All three are safe for concurrent use.
- **Every referrers page is read.** The referrers index follows each
  `Link: <...>; rel="next"` header until none remains, up to 64 pages. A
  next page must be HTTPS on the registry's host; anything else, or a
  malformed `Link`, fails with `ErrInvalidManifest` (`pkg/image/registry.go`).

## Error semantics

All errors are sentinels in `pkg/image/errors.go` and `pkg/signing/errors.go`,
wrapped in `errs.Detail` or `errs.Joined` so that `errors.Is` matches the
sentinel. `*SignerRevokedError` is a type instead, because it carries a time;
it unwraps to `ErrSignerRevoked`. The SDK re-exports the sentinels under the
`ErrImage` or `ErrSigning` prefix, except `ErrRepositoryMismatch`.

| Error | Returned when |
|---|---|
| `ErrInvalidReference` (`:24`), `ErrInvalidDigest` (`:28`) | The reference does not parse, or the digest is malformed or not SHA-256 where a tag is derived |
| `ErrKeyMismatch` (`:73`), `ErrNotCodeSigning` (`:77`), `ErrCertificateNotValid` (`:81`) | The signing certificate fails the code-signing check: `NewSigner` and the verifier both require the codeSigning EKU and digitalSignature usage |
| `ErrSoftwareKey` | `NewSigner`, `NewRepositorySigner` or `RequestCodeSigningCertificate` is given a signer that is not a `KMSSigner` naming a TPM, PKCS#11 or cloud KMS store: an in-memory private key, a wrapper naming no store, or a key of the software backend |
| `ErrLogRequired` | `NewSigner`, `NewRepositorySigner`, `NewImageSigner` or `NewRepositoryImageSigner` is given a configuration with no `Log` |
| `*tlog.AppendError` | `SignerConfig.Log` refused the `image-signed` entry; the cause is wrapped and nothing was pushed |
| `ErrTransparencyLogFailed` | `SignerConfig.TransparencyLog.Append` returned an error; the cause is joined and nothing was pushed |
| `ca.ErrTenantRequired` | `RequestCodeSigningCertificate` is given a blank tenant |
| `ErrRepositoryMismatch` (`:51`) | A signer built from a repository's key is asked to sign an image of another repository |
| `ErrUnsupportedKey` (`:84`) | The key is not RSA, ECDSA (P-224, P-256, P-384, P-521) or Ed25519, or is a repository RSA key that does not sign PKCS#1 v1.5 over SHA-256 |
| `cryptoagility.ErrNoAllowedAlgorithm`, `cryptoagility.ErrAlgorithmRetired` | A crypto policy does not allow the signature, or its verify-until date has passed |
| `ErrRegistryUnavailable` (`:112`) | Retries ran out on 5xx or transport errors |
| `ErrRedirectRefused` | A registry or realm redirect leads to a destination other than HTTPS, or past 10 redirects |
| `ErrRegistryAuth` | A Bearer challenge is malformed or has no HTTPS realm, or the realm issues no token |
| `ErrRegistryCredentials` (`:120`) | `Auth.Password` cannot be opened, for example after it was destroyed |
| `ErrNoTrustedRoots` (`:169`) | The root store fails or holds nothing for the purpose |
| `ErrNoAttestation` (`:173`) | Neither the referrers nor the `.att` tag hold an attestation |
| `ErrNoValidAttestation` (`:176`) | Attestations exist but none verified; the cause joins each failure |
| `ErrInvalidAttestation` (`:180`) | The attestation has no certificate or more than one, an undecodable chain, or an undecodable timestamp annotation |
| `ErrSignatureInvalid` (`:200`) | No envelope signature verifies under the certificate key |
| `ErrSubjectMismatch` (`:192`), `ErrPredicateTypeMismatch` (`:196`) | The statement names another digest, or has the wrong predicate type |
| `ErrSigningKeyMismatch` (`:208`) | The certificate carries another key than `SigningKeys` names for the repository |
| `ErrUntrustedSigner` (`:204`) | The certificate does not chain to a trusted root for codeSigning at the verification time |
| `ErrRevocationsRequired` (`:213`) | `NewVerifier` is given a configuration with no `Revocations` |
| `ErrSignerRevoked` (`:218`) | The signing certificate is revoked and no verified timestamp is from before the revocation; the error is a `*SignerRevokedError` with the revocation time in `RevokedAt` |
| `ErrTimestampRequired` (`:284`) | `RequireTimestamp` is set and the attestation has no timestamp |
| `ErrTimestampMismatch` (`:263`), `ErrTimestampUntrusted` (`:271`) | The token does not cover the envelope or echo the nonce, or does not chain to `TimestampRoots` |
| `ErrTimestampExtKeyUsage` | The TSA certificate's extended key usage is not exactly id-kp-timeStamping, marked critical (RFC 3161 section 2.3) |
| `ErrTimestampRootsRequired` (`:280`) | `RequireTimestamp` is set without `TimestampRoots`, or `VerifyTimestamp` gets no roots |
| `signing.ErrPublicKeyRequired` (`pkg/signing/errors.go:35`) | The public key is nil |
| `signing.ErrUnsupportedKeyType` (`:42`) | The key is not RSA or ML-DSA |
| `signing.ErrInvalidHashFunction` (`:29`) | The hash of an RSA signature is not SHA-256, SHA-384 or SHA-512, or that of an ML-DSA signature is not zero |
| `signing.ErrSignatureRequired` (`:38`) | The signature is empty |
| `signing.ErrVerificationFailed` (`:45`) | The signature does not verify; the cause is the `SimpleVerifier` error |

There is no transport mapping; the feature has no route.

## Configuration

`RegistryOptions` (`pkg/image/registry.go:118`) uses its default for any zero
field (`pkg/image/registry.go:40`):

| Field | Default |
|---|---|
| `Timeout` | 30 s per request |
| `MaxRetries` | 3 retries; also how often a failed write of the `.att` tag is repeated |
| `RetryDelay` | 1 s |
| `UserAgent` | `go-xkms-image` |
| `RootCAs` | The system pool |
| `Auth` | No credentials; a Bearer challenge is still followed anonymously |

`NewRFC3161Client` uses a 30 s HTTP timeout when it is given no client
(`pkg/image/timestamp.go:40`). Manifests are capped at 4 MiB and blobs at
32 MiB.

## Persistence

None. Attestations live in the registry.

## Test strategy

Unit tests run with `make test-image`, against `httptest` servers only:

- **Registry fake.** `newTestRegistry` (`pkg/image/helpers_test.go:369`)
  serves manifests, blob uploads and, when enabled, the referrers API. Tests
  turn referrers off to exercise the `.att` fallback, page the referrers
  index or set its `Link` header, make the registry
  unavailable for a number of requests to exercise retries, require a bearer
  token (optionally issued by its own `/token` realm behind a Bearer
  challenge), redirect uploads, and tamper with stored blobs.
- **TSA fake.** `newTestTSA` (`pkg/image/helpers_test.go:703`) answers with
  CMS-signed tokens. A tamper hook edits each `TSTInfo` (imprint, nonce,
  time), and the status can refuse. `timestampResponse` builds tokens with
  the wrong algorithms, attributes, signer count or certificates.
- **PKI.** `newTestPKI` (`pkg/image/helpers_test.go:158`) builds a root that
  issues code-signing and timestamping leaves. Signers cover RSA, ECDSA and
  Ed25519.
- **End to end.** `verifier_test.go` signs and verifies through both stores.
  It covers the timestamped expired-certificate case, an untrusted TSA, and a
  valid attestation found among invalid ones.
- **SDK.** `sdk/go/image_test.go` proves the aliases are the package types,
  pins every sentinel by identity, and runs `VerifySignature` both ways.

There is no integration suite against a real registry or TSA; the fakes
above speak the OCI distribution and RFC 3161 wire protocols.

## image-signing

The detail behind the `image-signing` row of [SPEC.md](../SPEC.md).

- The reference parsing, the registry referrer push, the RFC 3161 client and
  their tests come from go-trusted-platform's `pkg/image`. cosign's
  verify-attestation reads both the referrer and the `.att` tag.
- `pkg/signing.Verify` is go-trusted-platform's manifest RSA check as the
  verify half of `pkg/signing`: RSA keys only, through the one existing RSA
  verify, `types.SimpleVerifier`; its five tests move with it. The manifest
  format and its attestation-key extraction stay in go-trusted-platform and
  call this verify through go-quicbaas.

Open:

- The transparency-log append, on go-qrdb's `pkg/vlog` appender (go-qrdb
  #722).
- go-quicbaas replacing its Tier 0 `ImageSignature` with `VerifyImage` and
  re-exporting the `pkg/signing` verify.
- go-trusted-platform dropping its `pkg/image`.

Seams: provides go-quicbaas (`VerifyImage` and the `pkg/signing` verify),
through which go-trusted-platform consumes the `pkg/signing` verify.

## Observability

`pkg/image` neither logs nor emits metrics. Callers log the returned errors.
