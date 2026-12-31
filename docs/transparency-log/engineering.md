# Transparency Log — Engineering Contract

> **Status: NORMATIVE** · Feature: `transparency-log` · Repo: `go-xkms` · Last verified: 2026-12-26

This page covers the checkpoint format of the `transparency-log` SPEC row
(owner ruling 122): `pkg/ca/checkpoint`. go-qrdb's verifiable-log type (go-qrdb #722) is in the
go-qrdb release go-xkms pins (v0.58.7-alpha): `VlogClient`,
`vlog.HeadSignerProvider` and `node.WithHeadSignerProvider`. The CA key signs
the log's heads, and the node CA's issuances and revocations are logged (see
[CA issuance log](#ca-issuance-log) and
[Revocation entries](#revocation-entries) below); the append, head and proof
verbs are not there yet (plan: `docs/plans/1601.md`). One blocker remains
upstream: go-qrdb's head signer accepts only Ed25519 and ECDSA P-256, so until
a go-qrdb release accepts every algorithm go-xkms offers and those an
application registers, a configured log key of another algorithm is refused at
start.

Specifications, both pinned at C2SP commit `e5746a0b`:
[c2sp-tlog-checkpoint.md](../references/c2sp-tlog-checkpoint.md) and
[c2sp-signed-note.md](../references/c2sp-signed-note.md).

## Exported surface

`sdk/go/checkpoint` re-exports every name below unchanged, with type aliases
and `var` assignments, so `errors.Is` matches across the boundary.

```go
type Checkpoint struct {
	Origin     string
	Size       uint64
	Hash       []byte   // HashSize (32) bytes, RFC 6962 SHA-256 root
	Extensions []string // optional, each non-empty
}

func (c *Checkpoint) Marshal() ([]byte, error)
func ParseCheckpoint(text []byte) (*Checkpoint, error)
func SignCheckpoint(c *Checkpoint, signers ...*Signer) ([]byte, error)
func OpenCheckpoint(note []byte, verifiers ...*Verifier) (*Checkpoint, *Note, error)
func OpenCheckpointSignedBy(note []byte, required []*Verifier, others ...*Verifier) (*Checkpoint, *Note, error)

func NewSigner(name string, signer crypto.Signer, opts ...SignerOption) (*Signer, error)
func WithAlgorithm(id string) SignerOption
func (s *Signer) VerifierKey() string
func (s *Signer) Verifier() *Verifier
func NewVerifier(vkey string) (*Verifier, error)
func (v *Verifier) SameKey(other *Verifier) bool

func Sign(text []byte, signers ...*Signer) ([]byte, error)
func Open(note []byte, verifiers ...*Verifier) (*Note, error)

func Register(alg Algorithm) error
```

`Checkpoint` is at `pkg/ca/checkpoint/checkpoint.go:31`, `Marshal` at `:49`,
`ParseCheckpoint` at `:72`, `SignCheckpoint` at `:120`, `OpenCheckpoint` at
`:131`, `OpenCheckpointSignedBy` at `:149` and `SameKey` at `:170`. `NewSigner` is at `signer.go:62`, `WithAlgorithm` at `:49`,
`VerifierKey` at `:107` and `NewVerifier` at `:143`. `Sign` is at
`note.go:72` and `Open` at `:112`. `Algorithm` is at `algorithm.go:57` and
`Register` at `:169`.

`pkg/ca/tlog` adds extra signatures to a checkpoint
([Extra signatures](#extra-signatures)). The SDK does not re-export these:

```go
func AddSignatures(note []byte, own []*checkpoint.Verifier, extra ...*checkpoint.Signer) ([]byte, error)

type LogKeyError struct{ Signer string }

type HeadVerifierSource interface {
	HeadVerifiers(ctx context.Context, log qrdbsdk.HeadSignerRequest) ([]*checkpoint.Verifier, error)
}

func (p *HeadSignerProvider) HeadVerifiers(ctx context.Context, log qrdbsdk.HeadSignerRequest) ([]*checkpoint.Verifier, error)

type Cosigner struct {
	Heads    HeadVerifierSource
	Database string // empty is go-qrdb's default database
	Signers  []*checkpoint.Signer
}

func (c *Cosigner) Cosign(ctx context.Context, tenant, log string, note []byte) ([]byte, error)
```

`AddSignatures` is at `pkg/ca/tlog/cosign.go:50`, `HeadVerifiers` at `:91` and
`Cosign` at `:124`.

## CA issuance log

The node's CA writes the `cert-issued` entry of every certificate it issues
before it hands the certificate out (#2661). `pkg/ca/tlog.IssuanceLog`
implements `ca.IssuanceLog` over go-qrdb's `VlogClient`:

- One log, `ca-issuance` (`tlog.IssuanceLogName`), in the CA's database
  (`certstore.DatabaseName`), in the system tenant; each entry names its
  tenant. go-qrdb lets the node's service principal, a system-tenant
  identity, reach only the system tenant's logs, and no tenant principal
  reaches them, so no tenant sees another's entries. The log's origin is
  `go-xkms/ca-issuance/system` (`tlog.IssuanceLogOrigin(tlog.SystemTenant)`).
- The log is created on first use: list, then create, then list again when
  the create fails, so a log another node created is used. A failed create
  is retried on the next append.
- The entry body is JSON: `kind` (`cert-issued`), `certificate_sha256` (hex),
  `serial` (hex), `profile` and `tenant` when set. An append must answer one
  entry written; any other answer, and every list, create or append error,
  refuses the issuance.
- Calls run under the node's service context (`qrdb-service:xkms`, on a
  cluster member `qrdb-service:xkms-cluster-member`) bound to the system
  tenant; the principal holds `vlog:list`, `vlog:create`, `vlog:append`
  and `vlog:get`.
- go-qrdb compiles its log service only with the `qrdb_vlog` build tag. The
  Makefile's `CORE_TAGS`, `SERVER_BUILD_TAGS`, `ALL_TAGS` and `TEST_TAGS`
  carry it. A build without it has no log service
  (`server.vlogServiceCompiledIn` is false): the node's CA issues through
  the internal `UnloggedIssuance` opt-out, and `compose.BuildCA` logs the
  start-up warning naming the `transparency-log` row. No configuration
  setting reaches the opt-out.
- A server without a go-qrdb node has no log: `initializeCA` refuses with
  `server.ErrCAIssuanceLogUnavailable`. The bootstrap CAs that run before
  the node exists (the init ceremony, cluster ACME first-node provisioning)
  keep the internal `UnloggedIssuance` opt-out and log a warning.

## Entry kinds of the layers above

`pkg/ca/tlog` (`entry_caller.go`) defines the kinds the layers above go-xkms
append, each under the caller's SPIFFE ID. Every entry carries the hex
SHA-256 of its document, never the document:

| Kind | Log | Fields after `kind` |
|---|---|---|
| `external` | `external` | `event`, `sha256`, `spiffe_id` |
| `manifest-head` | `manifest` | `sha256`, `spiffe_id` |
| `manifest-head-revoked` | `manifest` | `sha256`, `reason`, `spiffe_id` |
| `manifest-declaration` | `manifest` | `sha256`, `spiffe_id` |
| `manifest-declaration-revoked` | `manifest` | `sha256`, `reason`, `spiffe_id` |
| `validation-registry-revision` | `validation-registry` | `sha256`, `spiffe_id` |

An entry is encoded only when every field passes its check, and a refused
entry is never appended: `sha256` is 64 lower-case hex characters,
`spiffe_id` parses with `spiffe.ParseWorkloadID` and is in canonical form,
`reason` is not blank, and `event` (such as go-quicbaas's `admission`,
`deployment` or `policy-change`) is 1 to 64 lower-case letters, digits and
`-`. A refusal is an `*InvalidEntryError` naming the kind and the field,
wrapping `ErrDigestInvalid`, `ErrSPIFFEIDInvalid`, `ErrReasonEmpty` or
`ErrEventInvalid`; `AppendEntry` returns it inside an `*AppendError`. The
append verb writes these kinds, each behind its own permission: see
[Verbs](#verbs).

## Ceremony entries

`threshold.NewTransparencyLog` is the `threshold.CeremonyLog` over a
`tlog.Appender`: each ceremony of a CA key held by a quorum (SPEC row
`threshold-ca`) appends one `ca-ceremony` entry to the `ceremony` log. Its
fields after `kind` are `ceremony` (`keygen`, `sign`, `issue`, `refresh` or
`reshare`), `key_id`, `suite` for a threshold key or `algorithm` for a whole
key, `epoch`, `threshold`, `holders`, `participants`, `removed`, `sha256` and
`serial` (hex) when there are any, and `time`.
`holders`, `participants` and `removed` are counts: an entry can never be
removed, so it does not name the share holders.

An `issue` ceremony also appends the certificate's `cert-issued` entry to the
`issuance` log, after the ceremony entry: `sha256`, `serial`, and `profile` and
`tenant` when set. The caller of `IssueCertificate` names both with
`threshold.WithProfile` and `threshold.WithTenant`; a CA certificate with no
profile named is logged under `ca`. For a whole key the two labels are part of
the proposal, so the holders approve them: `ProposeIssue` and
`IssueCertificate` take the same options, and an approval given for other
labels is refused with `ErrApprovalRefused`. Approvals signed before the labels were
added are refused too.

A ceremony with an entry that is not written, either one, fails with
`threshold.ErrCeremonyLog` and hands nothing out. When only the `cert-issued`
entry fails, the ceremony entry stays in the log for a certificate nobody got. No server or command builds a threshold authority yet.

## Revocation entries

`CA.Revoke` stores the revocation first, marked log-pending, and then appends
the `revoked` entry (`serial` in hex, `reason`) to the `revocation` log. From
the first write on, the certificate is revoked in the CRL and in OCSP answers,
and nothing the log does changes that:

- When the append fails, `Revoke` returns the error and the record stays
  pending. Calling `Revoke` again with the same reason appends the entry; a
  revocation already logged answers `ErrAlreadyRevoked`.
- When the node stops between the two writes, the next start appends the entry
  (`CA.FlushPendingRevocations`, called once the head signer is bound). What
  cannot be appended then is retried after one minute, then after twice the last
  wait, up to 15 minutes, until it is in the log or the node stops, and each
  failure is logged as a warning.
- The flush goes through the pending records oldest first. It stops at the
  first append the log refuses. A record that is corrupt or that another node
  is completing is reported and does not hold back the others.
- One completer at a time appends an entry: it claims the record for five
  minutes, and a claim a stopped node left lapses after that. Until then others
  get `ErrRevocationLogPending`.

The retry covers only what a start found pending and could not append. A revocation whose append fails while the node runs is retried by the
caller or at the next start, unless that retry is still running: each round
goes through every pending record.

## An appender that must not skip

go-qrdb signs log heads with Ed25519 and ECDSA P-256 only. For any other CA
key `NodeAppender.Append` writes nothing and returns nil, so that the CA goes
on issuing. `tlog.Required` returns an appender that fails with the
`*UnsupportedKeyError` instead. Image signing and ceremonies append through
it, so neither hands out anything that is not in the log.

## Checkpoint body

tlog-checkpoint §Note text. `ParseCheckpoint` (`checkpoint.go:70`) is strict:

- the text must be valid note text that ends in a newline;
- it must have at least three lines, and none may be empty;
- the tree size is ASCII decimal with no sign and no leading zero ("0" is
  allowed), and it must fit in 64 bits (`parseTreeSize`);
- the root hash is canonical padded standard base64 of exactly 32 bytes;
- any further lines are returned as `Extensions`.

`Marshal` refuses a root hash that is not 32 bytes, an empty line, a line
containing a newline, and a control character. Refusals are typed:
`ErrMalformedCheckpoint`, `ErrInvalidTreeSize` and `ErrInvalidRootHash`.

## Signed note

The format follows signed-note §Format and §Signatures.

`Sign` (`note.go:73`):

- refuses text that is empty, does not end in a newline, is not UTF-8, or
  holds a control character other than newline (`ErrInvalidText`);
- refuses two signers that share a name and a key ID (`ErrDuplicateSignature`);
- writes one `— <name> base64(keyID || sig)` line per signer.

`Open` (`note.go:113`) splits the note at its last blank line (`parseNote`,
`:168`). Every following line must be a signature line:

- the line starts with an em dash and a space;
- the key name is valid;
- the signature is canonical base64 of at least five bytes.

`Open` accepts at most `MaxSignatures` (100) signature lines; the spec
requires at least 16. It also refuses:

- a duplicated (name, key ID) pair: `ErrDuplicateSignature`, per
  tlog-checkpoint §Signatures;
- two verifiers for the same (name, key ID): `ErrDuplicateVerifier`;
- a signature from a known key that fails to verify: `ErrSignatureInvalid`;
- a note with no verified signature: `ErrNoValidSignature`.

Signatures from unknown keys are not errors. `Open` returns them in
`Note.Unverified`, so a cosigner can carry them forward.

`Signer.sign` (`signer.go:117`) verifies each signature it produces. A
`crypto.Signer` that signs with a scheme other than the selected algorithm's
fails with `ErrSigningFailed` and never yields a bad note.

### Extra signatures

A checkpoint can carry signatures of further keys beside the log's own, for
example an ML-DSA one on a head the CA signs with ECDSA. `tlog.AddSignatures`
appends one line per extra signer. The text and the lines already there stay
byte for byte, and each new line covers the same text.

**The rule.** A checkpoint counts only when the log's own key signed it. Extra
signatures alone never make it valid, also when the reader holds the verifiers
of the extra keys. `Open` and `OpenCheckpoint` do not check this: they accept a
note as soon as any supplied verifier matched. Use `OpenCheckpointSignedBy`.
Its `required` verifiers are the log's own keys, and every one of them must
have signed, or it returns `ErrSignatureMissing`. Its `others` are checked too
and never stand in for a required key.

`AddSignatures` refuses, before any extra key signs:

- a checkpoint the log's own key did not sign: `ErrSignatureMissing`, or
  `ErrSignatureInvalid` when the log's line does not match the text;
- an extra signer with the name and key ID of another line:
  `ErrDuplicateSignature`;
- an extra signer that holds the log's own key: `*LogKeyError`;
- a result of more than `MaxSignatures` lines: `ErrTooManySignatures`.

When an extra signer fails, the call fails and returns no checkpoint.

### Verifier keys

signed-note §Verifier keys: `<name>+<hex(key ID)>+<base64(type || public key)>`.
`NewVerifier` (`signer.go:144`) refuses:

- a key ID that is not exactly eight lowercase hex digits;
- non-canonical base64;
- an unregistered type byte or extended identifier;
- a key ID that does not match the one derived from the name and key
  (`ErrKeyIDMismatch`).

The known-answer test is the specification's own example vkey and note
(`note_test.go:31`).

## Algorithms

The algorithm registry is the copy-on-write snapshot `algorithms`
(`algorithm.go:137`), held in an `atomic.Pointer`:

- lookups take no lock;
- `Register` publishes a new snapshot with a compare-and-swap loop;
- dispatch is by map, keyed both by ID and by type byte.

`NewSigner` takes the algorithm from the key's `Public()`
(`selectAlgorithm`, `algorithm.go:259`):

1. The algorithm named by `WithAlgorithm`, if given.
2. Otherwise, the registered algorithm with an assigned type byte that
   accepts the key.
3. Otherwise, the one extended algorithm that accepts it.
4. Otherwise, `ErrUnsupportedKey`, or `ErrAmbiguousAlgorithm` listing the
   candidates.

There is no default algorithm. An RSA key always needs `WithAlgorithm`: six
RSA algorithms accept it.

### Type bytes and the 0xff encoding

These assignments follow signed-note §Signature types.

| ID | Type | Key material | Signed message |
|----|------|--------------|----------------|
| `ed25519` | `0x01` | 32-byte RFC 8032 key | note text |
| `ecdsa` | `0x02` | DER SPKI, P-256/P-384/P-521 | SHA-256(text), ASN.1 signature |
| `go-xkms/ecdsa-p224-sha256` | `0xff` | DER SPKI, P-224 | SHA-256(text) |
| `go-xkms/ecdsa-p384-sha384` | `0xff` | DER SPKI, P-384 | SHA-384(text) |
| `go-xkms/ecdsa-p521-sha512` | `0xff` | DER SPKI, P-521 | SHA-512(text) |
| `go-xkms/rsa-pkcs1-sha{256,384,512}` | `0xff` | DER SPKI, ≥ 2048 bits | PKCS#1 v1.5 over the digest |
| `go-xkms/rsa-pss-sha{256,384,512}` | `0xff` | DER SPKI, ≥ 2048 bits | PSS, salt = digest length |
| `go-xkms/ml-dsa-{44,65,87}` | `0xff` | FIPS 204 public key | note text, empty context |

An extended (`0xff`) algorithm is encoded in the verifier key and in the key
ID hash as:

    0xff || uint8(len(ID)) || ID || public key

`Algorithm.keyType` is at `algorithm.go:96`. The key ID is
SHA-256(name || 0x0A || type || public key)[:4], where type is that whole
prefix (`recommendedKeyID`, `algorithm.go:120`). Two extended algorithms
therefore never share a key ID for the same name and key.

Type `0x02` uses SHA-256(SPKI)[:4], as signed-note requires (`spkiKeyID`,
`builtin.go:139`).

Pure ML-DSA is not type `0x06`. signed-note assigns that byte to the
timestamped ML-DSA-44 checkpoint cosignature of c2sp.org/tlog-cosignature,
which signs a different message.

`NewSigner` accepts a `*mldsa.PublicKey`, or any key with a
`MLDSA() (*mldsa.PublicKey, error)` method. The software key provider's
`MLDSAPublicKey` has that method (`pkg/keyprovider/quantum/signer.go:52`).

### Registering an algorithm

`Register` (`algorithm.go:170`) takes an `Algorithm`:

- `ID`: 1–255 printable ASCII bytes with no spaces, namespaced
  (`example.com/my-alg`);
- `Type`: `TypeExtended`, or an assigned byte that no algorithm holds yet;
- `SignerOpts`, `EncodePublicKey`, `DecodePublicKey` and `Verify`.

It refuses:

- an incomplete definition: `ErrInvalidAlgorithm`;
- the bytes `0x03`, `0xfa`–`0xfe`, or any byte not assigned:
  `ErrReservedType`;
- an ID or type byte that is already registered: `ErrDuplicateAlgorithm`.

A registered algorithm applies to every `NewSigner` and `NewVerifier` call
made after `Register` returns.

## Tests

`make test-ca` covers `pkg/ca/checkpoint`, with 99.7% statement coverage.
The tests check:

- a sign/open round trip and a tampered body for every built-in;
- the spec's known-answer vector;
- unknown keys, wrong keys and malformed notes;
- malformed verifier keys and malformed checkpoints;
- registry refusals, a concurrent `Register` under `-race`, and a custom
  Ed25519ph algorithm round trip.

## Entry kinds

`pkg/ca/tlog/entry.go` defines the three kinds go-xkms appends itself. Each
entry is a JSON object with a `kind` field.

| Kind | Log | Fields |
|---|---|---|
| `cert-issued` | `issuance` | `sha256` (of the certificate DER), `serial`, `profile`, `tenant` |
| `image-signed` | `image-signing` | `image_digest`, `envelope_sha256`, `signer` (SHA-256 of the signing certificate DER) |
| `revoked` | `revocation` | `serial`, `reason` |

The node's CA also writes a `cert-issued` entry to its own log, `ca-issuance`,
with the fields listed under [CA issuance log](#ca-issuance-log).

The kinds of the layers above are under
[Entry kinds of the layers above](#entry-kinds-of-the-layers-above), and the
`ca-ceremony` kind is under [Ceremony entries](#ceremony-entries).

## Head signer

`pkg/ca/tlog.HeadSignerProvider` implements go-qrdb's `HeadSignerProvider`. It
returns a signer over the CA key, the same `crypto.Signer` that go-qrdb's
`cakey.Provider` exposes. Today it signs with Ed25519 and ECDSA P-256 keys
only. The SPEC row asks for every key go-xkms offers.

`HeadVerifiers` returns the verifier of the CA's current key for one log. A
head the CA signed before its key was rotated does not verify under it.

## Verbs

Four verbs append to a log, read its signed head, and prove an entry or an
earlier tree. The service is `pkg/xkms/servicer_tlog.go`.

| Verb | REST and QUIC, under `/api/v1/transparency-log/{log}` | gRPC and Unix | MCP | `xkmsctl transparency-log` |
|---|---|---|---|---|
| Append | `POST /entries` | `TransparencyLogAppend` | `transparency.log.append` | `append` |
| Signed head | `GET /head` | `TransparencyLogHead` | `transparency.log.head` | `head` |
| Inclusion proof | `GET /inclusion-proof?index=&size=` | `TransparencyLogInclusionProof` | `transparency.log.inclusion_proof` | `inclusion-proof` |
| Consistency proof | `GET /consistency-proof?size1=&size2=` | `TransparencyLogConsistencyProof` | `transparency.log.consistency_proof` | `consistency-proof` |

The Go SDK's `Client` has the four methods under their gRPC names, and the
TypeScript SDK has them in `transparencyLog`. The embedded transport serves
them once `XKMSService.SetTransparencyLog` has wired a log; without one, as in
a server built without `qrdb_vlog`, they answer `ErrNotConfigured`. The USB
transport does not serve them.

**Logs.** The verbs reach the logs of the caller's own tenant that
[Entry kinds](#entry-kinds) and
[Entry kinds of the layers above](#entry-kinds-of-the-layers-above) name. A
log exists from its first entry on; before that a read answers not found. The
certificates of the node's CA are in the system tenant's `issuance` log. The
`ca-issuance` log is in the CA's own database and the verbs do not reach it.

**Append.** The request gives the entry's `kind`, the `sha256` of its
document, and an `event` or a `reason` where the kind has one. The answer is
the log and the entry's index. The kind selects the log. A request that names
another log is refused, and a REST caller that names none writes `-` for
`{log}`. The entry's `spiffe_id` is the caller's own and is not a field of the
request: `user/<username>` for a user account and `svc/<subject>` for any
other caller, in the caller's tenant. The kinds go-xkms writes itself
(`cert-issued`, `image-signed`, `revoked`, `ca-ceremony`) are refused.

**Permissions.** The resource is `transparency_log`. Every verb, append
included, needs `get`. An append also needs the action of its kind:

| Kind | Action |
|---|---|
| `external` | `append_external` |
| `manifest-head` | `append_manifest_head` |
| `manifest-head-revoked` | `revoke_manifest_head` |
| `manifest-declaration` | `append_manifest_declaration` |
| `manifest-declaration-revoked` | `revoke_manifest_declaration` |
| `validation-registry-revision` | `append_registry_revision` |

A custom role that holds an append action without `get` is therefore refused.
go-qrdb checks the same caller again, so a custom role also needs
`vlog:append` to append, `vlog:head` to read a head and `vlog:proof` to get a
proof. The built-in roles are listed in
[the RBAC page](../rbac/engineering.md).

**Tenants.** `tenant_id` is optional and names the caller's own tenant. Any
other is answered as not found, for a system-tenant caller too. A service
principal acting inside a tenant needs a delegation that tenant issued and is
refused without one (`ErrNoDelegation`).

**Signed head.** The answer is the size and root hash of the current tree and
the checkpoint over them. When the stored checkpoint is missing or older than
the tree, the log's own key signs the current head first, so a caller who may
only read still gets a signed head. When that fails the read fails: an
unsigned or older head is never returned as the current one. An append does
not depend on it.

**Extra signatures on the head.** With `TransparencyLogConfig.Cosigner` set,
every head answered carries one more line per extra signer, whether it was
stored, signed for this call or signed by another reader. The lines are not
stored: the extra keys sign on each read. When a line cannot be added the read
fails, and this includes a stored head that the CA's current key did not sign.
The server sets no `Cosigner`, as it has no setting for extra keys; a program
that embeds the service can set one.

**Checking an answer.** The head and the proofs are go-qrdb's, passed on
unchanged but for the extra signature lines. Neither the SDKs nor `xkmsctl` verify them. Open the checkpoint
with `OpenCheckpointSignedBy` of `pkg/ca/checkpoint` (`sdk/go/checkpoint`) and
the log's public key before trusting its size and root, then check the proof (RFC 9162) against that root.

**Refusals.** Every transport takes the status of a refusal from
`pkg/api/apierrors`, and the Go SDK returns the typed errors
`sdk/go/transparency_log.go` names on every transport. An unexpected failure
is answered with a fixed message, and its cause is logged on the server.

go-quicbaas is a planned consumer. It appends its admissions, deployments and
policy changes to the log.
