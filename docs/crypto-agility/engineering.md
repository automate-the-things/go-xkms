# Cryptographic agility contract

> **Status: NORMATIVE** · Scope: go-xkms, and every contract or row in the stack that uses a cryptographic algorithm · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

The contract of SPEC row `crypto-agility`. No contract and no SPEC row in the stack fixes an algorithm: every cryptographic choice is an identified parameter with a default. This page is the one place that says how a choice is named, offered, limited by policy, protected against downgrade and retired. Other documents cite it and state only their default. Identifiers marked **new** are defined by this row.

## 1. Identifiers

One scheme: the canonical algorithm names of `pkg/types` (`pkg/types/algorithms.go`) and of the algorithm discovery response (`AlgorithmInfo`, `pkg/types/algorithm_discovery.go`). Nobody defines a second scheme, an alias or a numeric code of its own. A wire format with its own registry (COSE, JOSE, TLS, X.509, TPM, LUKS2) carries that registry's value, and the mapping to the name below is one table in go-xkms.

| Kind | Type in `pkg/types` | Names |
|---|---|---|
| Key algorithm | `KeyAlgorithmString` | `RSA`, `ECDSA`, `Ed25519`, `AES` |
| Post-quantum key algorithm | the `Algorithm` name of the discovery response | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |
| Curve | `EllipticCurve` | `P-256`, `P-384`, `P-521`, `X25519`, `Ed25519` (and `P-224`, `secp256k1`, outside every default) |
| Hash | `HashName` | `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512` (the registry also names legacy and BLAKE2 hashes) |
| Signature | `SignatureAlgorithmName` | `ECDSA-SHA256`, `ECDSA-SHA384`, `ECDSA-SHA512`, `Ed25519`, `SHA256-RSA-PSS`, `SHA384-RSA-PSS`, `SHA512-RSA-PSS`, `SHA256-RSA`, `SHA384-RSA`, `SHA512-RSA`; post-quantum signatures are named by their key algorithm (`ML-DSA-65`) |
| AEAD | `AEADAlgorithm` | `AES-128-GCM`, `AES-192-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305` |
| Key wrap | `KeyWrapAlgorithm` | `RSAES_OAEP_SHA_256`, `RSAES_OAEP_SHA_384`, `RSAES_OAEP_SHA_512`, `RSA_AES_KEY_WRAP_SHA_256`, `AES_KWP`, `AES_256_KWP`, `AES_GCM` |
| Key encapsulation suite (**new**) | a suite name of three parts, `<KEM>/<KDF>/<AEAD>` | The KEM is `DHKEM-<curve>` or an `ML-KEM-*` name; the KDF is `HKDF-<hash>`; the AEAD is an `AEADAlgorithm`. Example: `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` (HPKE, RFC 9180, base mode) |
| Hybrid (**new**) | two names joined by `+`, classical first | `ECDSA-SHA384+ML-DSA-65` for a signature pair; `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` for a suite |

A name is matched exactly, case included. An unknown name is refused, never mapped to a near one.

What a build supports is what the discovery verb reports (`Algorithms`, `XKMSService.Algorithms` in `pkg/xkms/servicer_backend.go`, served before authentication): per algorithm, its curves or key sizes, the backends that provide it, and whether it is post-quantum. The response gains (**new**) the AEAD, hash, key-wrap and key-encapsulation-suite lists and, for an authenticated caller, the set its tenant's policy allows.

## 2. Classes

| Class | Signatures | Key establishment |
|---|---|---|
| classical | `ECDSA-*`, `Ed25519`, `*-RSA-PSS`, `*-RSA` | `DHKEM-<curve>` suites; RSA and AES key wraps |
| post-quantum | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `ML-KEM-768`, `ML-KEM-1024` suites (`ML-KEM-512` outside FIPS mode only) |
| hybrid | a classical signature and an `ML-DSA-*` signature over the same bytes, both required | a suite whose KEM is a `+` pair, both shared secrets feeding the KDF |

Post-quantum and hybrid are offered for every use in section 3 whose format can carry them; a format with one signature (COSE_Sign1) carries a post-quantum one and no hybrid pair, and a format an outside standard fixes (Kubernetes service-account tokens) carries what that standard allows. The hybrid signature form is two signatures over the same bytes, one classical and one ML-DSA, with the signed payload naming both. Certificates of the internal PKI are pure ML-DSA, and a certificate in the ITU-T alternative-signature form is verified only (`pq-x509`); the CA issues none, and issuance in the IETF LAMPS composite form is separate work that starts once that specification is published. The hybrid key-establishment form is an HPKE suite whose KEM combines ML-KEM with an elliptic-curve DH (`DHKEM-X25519+ML-KEM-768`; in a FIPS build `DHKEM-P-256+ML-KEM-768`), and the TLS group `X25519MLKEM768` (`SecP256r1MLKEM768` in a FIPS build). A class with no implementation for a use is reported absent by the discovery verb until its row ships.

## 3. Uses and defaults

A default is what is used when neither side states a preference and policy allows it. It is never the only option.

| Use | Parameter carried | Where it is carried | Default |
|---|---|---|---|
| Key release wrap (`attested-key-release`) | key-encapsulation suite | `ReleaseRequest.Suites` (offer), `ReleaseResponse.Suite` (choice) | `DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` (FIPS build: `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM`; `pq-kem-wrap`), the same default the key-release protocol ([attested-key-release/engineering.md](../attested-key-release/engineering.md)) states; the classical `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` is offered for a caller without ML-KEM, and policy may refuse it |
| Evidence binding digest | hash | `ReleaseChallengeResponse.BindingHash`; the digest input names it | `SHA-512` |
| Measurement log digests | hash | each log entry and the log header | `SHA-384`, or the bank the launch register provides |
| Image layer key wrap (`image-key-wrap`) | key wrap, or a key-encapsulation suite | the ocicrypt key-provider annotation | `AES_256_KWP` under the tenant image key |
| OpenTofu state and plan data key (`state-key-provider`) | data key algorithm | the key provider's metadata (`data_key`) | `AES-256-GCM`, wrapped under the tenant state key |
| Image layer cipher | AEAD or the ocicrypt layer cipher | the layer's ocicrypt annotation | the ocicrypt default cipher, with an AEAD of the registry where the format allows one |
| Signed documents in DSSE: descriptors, policy documents other than the device-share policy, capability and usage records, release statements | signature algorithm (or a hybrid pair) | inside the signed payload and on each signature (section 5) | the hybrid pair `ECDSA-SHA384+ML-DSA-65` (`P-384`), two signatures in one DSSE envelope |
| Seeds (`seed-signing`) | signature algorithm (or a hybrid pair) | inside the signed payload and on each signature (section 5) | `ECDSA-SHA384` in a DSSE envelope, as the `seed-signing` row states; the hybrid pair `ECDSA-SHA384+ML-DSA-65` is offered, and becomes the default only when that row names it |
| Device-share policy statement (`device-policy-document`) | signature algorithm (or a hybrid pair) | inside the signed statement, which names it | `Ed25519`, as the `device-policy-document` row states; `ML-DSA-65` and the hybrid pair `Ed25519+ML-DSA-65` are offered, and one becomes the default only when that row names it |
| Reference values (signed CoRIM) | signature algorithm | the COSE_Sign1 protected header (`alg`) | `ML-DSA-65`; COSE_Sign1 carries one signature, so a reference value is never a hybrid pair, and `ECDSA-SHA384` on `P-384` is offered for a verifier without ML-DSA |
| Unit and node certificates | key algorithm and curve; the issuer's signature algorithm | the certificate | subject key `ECDSA` on `P-256`; issuer signature as the tenant CA's key gives, and a certificate a TLS handshake carries chains, leaf to root, through issuers that sign only with classical algorithms (`ECDSA`, or RSA where an outside verifier requires it), so the Go standard library verifies it; such a certificate is never issued under an `ML-DSA` CA key. The tenant CA therefore keeps a classical issuer chain for these certificates beside the pure `ML-DSA` chain of `pq-x509`, and a slice that cannot yet give both chains issues no handshake certificate under an `ML-DSA` key. An endpoint of a transport go-xkms serves or the SDK dials also holds an `ML-DSA-65` certificate (`pq-x509`) for the post-handshake proof of `pq-tls-auth`, beside the `ECDSA` certificate its TLS handshake carries; the certificates of other transports keep the single classical default until a row names theirs |
| Kubernetes service-account tokens | signature algorithm | the token header's `alg`, mapped from the registry | `ECDSA-SHA256` on `P-256`; upstream verifiers fix the JOSE algorithms |
| Transparency-log heads | signature algorithm, more than one allowed | the signed note | the log key's algorithm, co-signed with `ML-DSA-65` |
| LUKS2 volumes (`luks-key-release`) | cipher, key size, key-derivation function, integrity mode | the LUKS2 header | `aes-xts-plain64`; integrity mode none unless go-luks2 `integrity` is used |
| Stored secrets and sealed blobs | AEAD | the blob's header | `AES-256-GCM` |
| Wrapping between keys in the key service | key wrap | the wrapped-key record | `AES_256_KWP`; to an ML-KEM key, the HPKE suite with KEM `ML-KEM-768`, KDF `HKDF-SHA-256` and AEAD `AES-256-GCM` (`pq-kem-wrap`), the suite named in the wrapped-key record and bound into the HPKE `info` input (section 5); `RSAES_OAEP_SHA_256` to an RSA key |
| TLS and QUIC channels | key-exchange group | the handshake | `X25519MLKEM768` first (`SecP256r1MLKEM768` in a FIPS build); a policy may require a hybrid group |

A row or contract that uses one of these says "algorithms are negotiated per the cryptographic agility contract; default: X" and nothing more about algorithms.

**Defaults in code today.** The use table of `pkg/cryptoagility` (`use.go`; `Choose` reads it and `TestUseDefaults_Contract` pins it) still holds the classical defaults: `ECDSA-SHA384` for one use, `signed-document`, which covers the DSSE documents, seeds and reference values alike, and `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` for the key release wrap. The channel key-exchange group and the transparency-log co-signature are not uses of that table yet. Until the slices named here land, a call that states no preference gets those classical names, even where policy allows the default this table gives. The document or manifest states the class of what it produced as classical (section 4). The device-share policy statement is the exception: the slice that implements `device-policy-document` signs it with `Ed25519`, that row's default, from its first change, and no default of the use table overrides it. Each default of this table that differs from the use table is a step of the slice that first implements its names, made in the same change as that code. `pq-envelopes` splits `signed-document` into the four uses of this table, sets their defaults to the ones above, and updates `TestUseDefaults_Contract`. `pq-kem-wrap` adds the hybrid suites to the identifier table and sets the key release default and the ML-KEM key-service wrap. `pq-tls-auth` adds the channel group as a use. No earlier slice changes a default of the use table.

## 4. Policy

- **Supported set**: what the build and its backends report.
- **Operator policy** (**new**, a cluster-wide document): per use, an allow-list of names and a minimum strength (security bits; minimum RSA modulus; minimum hash output). The operator may also require a class for a use, for example hybrid for signed documents.
- **Tenant policy** (**new**, a tenant document): the same shape. It can only narrow the operator's set; a tenant policy naming something the operator's does not allow is refused at write.
- **Policy set** for a use: supported, filtered by operator policy, filtered by the tenant policy in force. It is a property of the deployment and the tenant, fixed when a policy is written, and depends on no key or call.
- **Allowed set** for a call: the policy set of the call's use and the caller's tenant, filtered by the key's own algorithm.
- **FIPS mode**: go-xkms keeps no approved list of its own. In a FIPS build the Go Cryptographic Module refuses non-approved algorithms, so they are absent from the supported set; a primitive implemented outside that module refuses in FIPS mode itself (`ML-KEM-512`), and no algorithm outside the approved set is ever a default.
- **Classical-only is explicit**: the rule applies to a use for which the build implements at least one post-quantum or hybrid name. That happens once the row that adds such a name for the use has shipped in the build's code, whether or not a configured backend declares the name. Such a use is *post-quantum capable*. With no operator policy, the policy set of such a use holds those names wherever a configured backend declares them. Classical-only is a property of the policy set, never of one call's allowed set: a post-quantum capable use whose policy set holds no post-quantum or hybrid name is classical-only, and only an operator policy that declares it so for that use makes it. Every operator or tenant policy write, whatever it changes (an allow-list, a minimum strength, a required class, the retirement of an algorithm), is checked against the complete policy set it would leave for each post-quantum capable use; a write that would leave such a use classical-only is refused unless the operator policy declares that use classical-only (a tenant policy narrows within that declaration and cannot make one). The policy set is filtered from the supported set, and the supported set from the configured backends, so a backend configuration alone can empty it. A deployment whose configured backends declare no post-quantum or hybrid name for a post-quantum capable use is classical-only by configuration and gets the same refusal; a fresh deployment on a classical-only cloud KMS or HSM is such a deployment. go-xkms therefore runs the check at every start, the first one included, and at each change of the supported set (a new build, a backend added, removed or reconfigured, FIPS mode switched on). It recomputes the policy set of every post-quantum capable use. A use whose policy set holds no post-quantum or hybrid name, while the operator policy does not declare it classical-only, is refused with an error naming the use: the service does not start, or the backend change is refused. The refusal holds until the operator policy is amended or a backend that declares such a name is configured. The first start needs no earlier state for this, because what the build implements is compiled into the binary, not reported by a backend. A build that implements fewer names than an earlier one would otherwise make a use stop being post-quantum capable unnoticed. go-xkms therefore keeps, in the cluster store beside the operator policy, the set of uses that any build it has run found post-quantum capable: a start adds to it and nothing removes from it. A start whose build implements no post-quantum or hybrid name for a use in that set is refused the same way unless the operator policy declares that use classical-only. Both checks and the recorded set are steps of the slice that implements the policy set; no code does them yet. A use that is not post-quantum capable and not in the recorded set is not classical-only by policy: a symmetric use such as an AEAD, an AES key wrap or a LUKS2 cipher; a use whose outside format fixes a classical algorithm, such as Kubernetes service-account tokens; a use whose post-quantum row has not shipped in the build. Its policy needs no declaration and is accepted at write, and the attestation manifest reports it as having no post-quantum or hybrid name in the build. A call whose allowed set holds no post-quantum or hybrid name only because its key's algorithm is classical (a signature with an existing `ECDSA` key, a wrap to an RSA key) is not classical-only and needs no declaration: the policy set still holds post-quantum or hybrid names, the call is served with its key's algorithm, and the document or manifest states the class of what it produced as classical. The manifest states every classical-only use. Accepting a classical-only peer is not a classical-only deployment; a policy that requires a class refuses such a peer (section 5).
- **Reporting the class**: every signed document, certificate and attestation result states the class (classical, post-quantum, hybrid) of each signature it carries. The attestation manifest's properties layer states, per signature, the algorithm, the class, the key backend and whether the key is hardware-rooted; and, per transport (TLS and QUIC channels), the negotiated key-exchange group. Hardware-rooted classical evidence (a TPM quote or a TEE report signed with a classical key) is reported the same way, with its class stated as classical, never left out or counted as post-quantum.
- A default outside the allowed set is replaced by the strongest allowed name for that use; if none is allowed the call fails with `ErrNoAllowedAlgorithm` (**new**), never with a weaker choice.

## 5. Negotiation and downgrade protection

1. The initiator sends an ordered offer list for each parameter; an absent list means "the default".
2. The responder picks the first offered name in its allowed set and returns it. No common name is `ErrNoAllowedAlgorithm`.
3. The offer list and the choice are inside what is authenticated: in the binding digest of an evidence-bearing call, in the signed payload of a signed document, in the `info` input of a key-encapsulation suite, in the handshake transcript of a channel. Changing either breaks the signature, the digest or the decryption.
4. A verifier checks the identifier it reads against its own policy before it uses the algorithm, and refuses an algorithm outside it even when the signature would verify.
5. A signed document names its signature algorithm (or hybrid pair) in the signed payload, and each signature names its key and key version. A hybrid document is valid only when every signature of the pair verifies. Removing one signature of a pair is detected because the payload names both.
6. An identifier in an unauthenticated position (a header outside the signature, an annotation the storage operator can edit) is a hint only and is checked against the authenticated copy.

Envelopes are formats, not algorithms. go-xkms supports these, each for its own use, and none is negotiated against another:

| Envelope | Used for | Algorithms it carries today |
|---|---|---|
| DSSE over an in-toto statement (`pkg/image`) | image signatures and attestations; the default envelope for every signed document of the stack | `RSA`, `ECDSA`, `Ed25519` keys; `ML-DSA-*` keys and hybrid pairs (one signature each in the envelope's list) with `pq-envelopes` |
| COSE_Sign1 (`pkg/attestation/refvalue`) | signed CoRIM reference values, as the format requires | the COSE algorithm of the signer's key, `ML-DSA-*` included with `pq-envelopes`; one signature, never a hybrid pair |
| JWS | ACME requests; service-account tokens through the external signer | the JOSE algorithm of the key |
| C2SP signed note (`pkg/ca/checkpoint`) | transparency-log heads | classical keys and `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| X.509 | certificates | the profile's key policy; pure `ML-DSA-*` certificates; alternative-signature certificates are verified only |

A use whose format is fixed by an outside standard (CoRIM, ACME, Kubernetes tokens, log checkpoints) keeps that envelope. Every other signed document of the stack uses DSSE.

An envelope with its own algorithm registry carries that registry's value for an ML-DSA signature, mapped to the canonical name by the one table of section 1 (`ToRegistry` and `FromRegistry`, `pkg/cryptoagility/registry.go`). A verifier reads the value from the authenticated position (the COSE protected header, the JWS protected header, the certificate's signature algorithm) and refuses a value the table does not map:

| Envelope | Field | `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87` |
|---|---|---|---|---|
| COSE_Sign1 (IETF ML-DSA for JOSE and COSE) | protected header `alg` (label 1) | `-48` | `-49` | `-50` |
| JWS (IETF ML-DSA for JOSE and COSE) | protected header `alg` | `"ML-DSA-44"` | `"ML-DSA-65"` | `"ML-DSA-87"` |
| X.509 (NIST CSOR) | `signatureAlgorithm` and the subject key's algorithm | `2.16.840.1.101.3.4.3.17` | `2.16.840.1.101.3.4.3.18` | `2.16.840.1.101.3.4.3.19` |
| TLS (IANA SignatureScheme) | the post-handshake proof of `pq-tls-auth` | `0x0904` | `0x0905` | `0x0906` |
| DSSE | none: DSSE has no algorithm field | the canonical name in the signed payload | the canonical name in the signed payload | the canonical name in the signed payload |

An ML-DSA public key in COSE and JOSE is of the key type `AKP` (COSE `kty` 7, JOSE `kty` `"AKP"`) of the same draft; the table holds no key-type entry for it yet, and `pq-envelopes` adds it before a COSE or JOSE ML-DSA key is produced or accepted. A DSSE signature names the signer's key and key version in its `keyid`, and the signed payload names the algorithm or hybrid pair (step 5 above).

## 6. Retiring an algorithm

1. The operator or tenant removes the name from policy for new use, and may keep it for verification for a stated grace period; with no grace stated, verification stops with use.
2. Existing material moves through the rotation paths that already exist: a new key version by key rotation (`key-management`, `key-version-cas`); named data keys rewrapped (`kms-dek-lifecycle`); certificates reissued at renewal (`acme-issuance`, with the unit lifetimes of `attested-workload-identity`); image layer keys rewrapped without re-encrypting layers (`image-key-wrap`); a volume's keyslot credential changed (`luks-key-release`); images re-signed (`image-signing`); reference values and release statements re-signed by the tenant's signing key (`release-signing-key`).
3. A report (**new**) lists, per tenant, the keys, certificates, wrapped keys and signed documents that still depend on a retired name, so retirement has an end.
4. After the grace period a document or ciphertext under the retired name is refused with `ErrAlgorithmRetired` (**new**).

## 7. Conformance

One suite (**new**) runs every contract that cites this page over every algorithm class the build supports: classical, post-quantum, hybrid, and the FIPS set in a FIPS build. Per use it proves: the default is chosen with no offer; each supported name round-trips; a name outside policy is refused by both sides; a tampered offer list or choice fails; a hybrid document with one signature removed fails; a retired name is refused after its grace. A contract is conformant for a class only when the suite passes for it, and a class with no implemented name for a use is reported as absent, not skipped silently.

## 8. Not parameters

Interfaces that are not cryptographic choices stay fixed and are not negotiated: the workload identity directory and file names, the default-deny rule of network policy, the SPIFFE name form, the envelope a standard fixes for its own use.

## pq-x509 (planned)

The requirement in full behind the `pq-x509` row of [SPEC.md](../SPEC.md). It is planned, not built.

- The CA issues, and the verifier validates, certificates with ML-DSA subject
  keys and ML-DSA issuer signatures through the single issuance path
  (`Issuer.Sign`), with the issuer key in any backend that declares ML-DSA.
- Certificates of the internal PKI are pure ML-DSA, and the ITU-T
  alternative-signature form (`pkg/ca/hybrid.go`) is kept for verification
  only.
- The row is complete with the pure ML-DSA chain and verify-only alternative
  signatures; issuance in the IETF LAMPS composite form is its own issue,
  opened once that specification is published.
- CSRs signed with ML-DSA are accepted, chains mixing classes are validated
  per policy, and CRLs and OCSP responses are signed in the issuer's class.
- Builds on `pq-signer` and `certificate-authority`.

Acceptance:

- An ML-DSA-65 root, intermediate and leaf chain issued from backend keys
  validates with go-xkms and is refused when the policy requires hybrid.
- A certificate in the alternative-signature form validates, and the CA issues
  none.

Seams: provides go-quicbaas `pq-everywhere` and go-trusted-platform
`pq-everywhere`.

## pq-envelopes (planned)

The requirement in full behind the `pq-envelopes` row of [SPEC.md](../SPEC.md). It is planned, not built.

- JWS and JWT, COSE_Sign1 and CoRIM, DSSE envelopes of signed documents,
  attestation results and the attestation manifest head are produced and
  verified with ML-DSA keys and with hybrid pairs through `pq-signer`.
- The digest follows the key and the algorithm, with no fixed SHA-256.
- JOSE and COSE use the ML-DSA algorithm identifiers of the IETF drafts the
  contract names, and DPoP accepts any allowed JWS algorithm.
- Builds on `pq-signer`.
- The general DSSE and in-toto envelope stays in go-xkms beside the signer;
  only image-specific code (OCI referrers, `VerifyImage`, image signing) moves
  to go-quicbaas.

Acceptance:

- An ML-DSA-65 JWT, a COSE_Sign1 CoRIM and a DPoP proof each round-trip.
- A hybrid-signed DSSE envelope verifies and fails when either signature is
  removed.
- An algorithm outside policy is refused by the verifier.

Seams: go-quicbaas `pq-image-admission` signs and verifies images and packages
over this row's signer and envelopes.

## pq-tls-auth (planned)

The requirement in full behind the `pq-tls-auth` row of [SPEC.md](../SPEC.md). It is planned, not built.

- Transports go-xkms serves and the SDK dials authenticate with post-quantum
  or hybrid signatures.
- The TLS handshake carries a classical certificate the Go standard library
  verifies, and a post-handshake proof signs the TLS exporter (RFC 9266
  channel binding) with the peer's ML-DSA or hybrid key from its `pq-x509`
  certificate, which the peer verifies before any request; this holds until
  the standard library supports post-quantum certificates in TLS.
- The key exchange is hybrid per `crypto-agility`, and a policy may require
  it.
- Builds on `pq-x509`.

Acceptance:

- An SDK client and `xkmsd` complete an ML-DSA-authenticated and keyed with
  the X25519MLKEM768 group session.
- A peer whose proof is missing or signed over another session's exporter is
  refused.
- A policy requiring a hybrid group refuses a classical-only client.

Seams: provides go-quicbaas `pq-everywhere` and go-trusted-platform
`pq-everywhere` (every transport of the stack).

## crypto-agility

The detail behind the `crypto-agility` row of [SPEC.md](../SPEC.md).

- Retiring an algorithm is a policy change; existing material is rewrapped or re-signed through `key-management`, `kms-dek-lifecycle`, `image-key-wrap`, `luks-key-release` and certificate renewal, with a report of what still depends on it.
- The operator policy may require a class per use (classical, post-quantum, hybrid); "post-quantum required" refuses a classical-only peer, key or document for that use.
- A classical-only deployment exists only by explicit operator policy, never by default, and its manifest says so.
- The attestation manifest's properties layer states, per signature, the algorithm, the class, the key backend and whether the key is hardware-rooted, and per transport the negotiated group, hardware-rooted classical evidence included.

## device-policy-document

The detail behind the `device-policy-document` row of [SPEC.md](../SPEC.md).

- The statement carries the tenant, a serial that only rises, the issue time, the policy and the signature algorithm's name, all inside the signature, and is returned as the exact bytes that were signed.
- Its key is created in the tenant's configured key backend on the first write, has that one use and is never exported; `DeviceSharePolicyKey` returns the public key, which a host pins.
- The default algorithm is Ed25519, named and limited per `crypto-agility`.
