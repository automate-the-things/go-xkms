# Cryptographic agility contract

> **Status: NORMATIVE** · Scope: go-xkms, and every contract or row in the stack that uses a cryptographic algorithm · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

The contract of SPEC row `crypto-agility`. No contract and no SPEC row in the stack fixes an algorithm: every cryptographic choice is an identified parameter with a default. This page is the one place that says how a choice is named, offered, limited by policy, protected against downgrade and retired. Other documents cite it and state only their default. Identifiers marked **new** are defined by this row.

## 1. Identifiers

One scheme: the canonical algorithm names of `pkg/types` (`pkg/types/algorithms.go`) and of the algorithm discovery response (`AlgorithmInfo`, `pkg/types/algorithm_discovery.go`). Nobody defines a second scheme, an alias or a numeric code of its own. Each name is declared once, in the lowest project that implements the algorithm, and every project above re-exports it, go-xkms included; the key-encapsulation suites are go-qrdb's one registry (`pq-key-delivery`). A stored record carries the name inside what is authenticated. A wire format with its own registry (COSE, JOSE, TLS, X.509, TPM, LUKS2) carries that registry's value, and the mapping to the name below is one table in go-xkms.

| Kind | Type in `pkg/types` | Names |
|---|---|---|
| Key algorithm | `KeyAlgorithmString` | `RSA`, `ECDSA`, `Ed25519`, `AES` |
| Post-quantum key algorithm | the `Algorithm` name of the discovery response | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` |
| Curve | `EllipticCurve` | `P-256`, `P-384`, `P-521`, `X25519`, `Ed25519` (and `P-224`, `secp256k1`, outside every default) |
| Hash | `HashName` | `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-256`, `SHA3-384`, `SHA3-512` (the registry also names legacy and BLAKE2 hashes) |
| Signature | `SignatureAlgorithmName` | `ECDSA-SHA256`, `ECDSA-SHA384`, `ECDSA-SHA512`, `Ed25519`, `SHA256-RSA-PSS`, `SHA384-RSA-PSS`, `SHA512-RSA-PSS`, `SHA256-RSA`, `SHA384-RSA`, `SHA512-RSA`; post-quantum signatures are named by their key algorithm (`ML-DSA-65`) |
| AEAD | `AEADAlgorithm` | `AES-128-GCM`, `AES-192-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`, `XChaCha20-Poly1305` |
| Message authentication code (**new** as a kind) | a name of two parts, `HMAC-<hash>` | `HMAC-SHA-256`, `HMAC-SHA-384`, `HMAC-SHA-512` (RFC 2104, over a `HashName`) |
| Key derivation function (**new** as a kind) | a name of two parts, `HKDF-<hash>` | `HKDF-SHA-256`, `HKDF-SHA-384`, `HKDF-SHA-512` (RFC 5869, over a `HashName`); the same name is the KDF part of a key encapsulation suite |
| Key wrap | `KeyWrapAlgorithm` | `RSAES_OAEP_SHA_256`, `RSAES_OAEP_SHA_384`, `RSAES_OAEP_SHA_512`, `RSA_AES_KEY_WRAP_SHA_256`, `AES_KWP`, `AES_256_KWP`, `AES_GCM` |
| Key encapsulation suite (**new**) | a suite name of three parts, `<KEM>/<KDF>/<AEAD>` | The KEM is `DHKEM-<curve>` or an `ML-KEM-*` name; the KDF is `HKDF-<hash>`; the AEAD is an `AEADAlgorithm`. Example: `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` (HPKE, RFC 9180, base mode) |
| Hybrid (**new**) | two names joined by `+`, classical first | `ECDSA-SHA384+ML-DSA-65` for a signature pair; `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` for a suite. A signature pair keeps this one name whichever form carries it: two signatures where the envelope has room for them, one composite signature where it has room for one (section 2); a format's own composite identifier is mapped to it by the table of section 5 |
| Key-exchange group (**new**) | TLS's own group name | `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`, `X25519`, `P-256`, `P-384`, `P-521`: every group the Go standard library has, mapped to its TLS code point by the one table |
| Password key-derivation function (**new** as a kind) | `KDFAlgorithm` of `pkg/crypto/kdf` | `Argon2id`, `PBKDF2` (with HMAC over a `HashName`). Argon2 is implemented outside the Go Cryptographic Module |

A name is matched exactly, case included. An unknown name is refused, never mapped to a near one.

What a build supports is what the discovery verb reports (`Algorithms`, `XKMSService.Algorithms` in `pkg/xkms/servicer_backend.go`, served before authentication): per algorithm, its curves or key sizes, the backends that provide it, and whether it is post-quantum. The response also lists the signature, hash, AEAD, key-wrap and key-encapsulation-suite names, the LUKS2 header values and the ocicrypt layer ciphers, and, for an authenticated caller, the set its tenant's policy allows.

## 2. Classes

| Class | Signatures | Key establishment |
|---|---|---|
| classical | `ECDSA-*`, `Ed25519`, `*-RSA-PSS`, `*-RSA` | `DHKEM-<curve>` suites; RSA and AES key wraps |
| post-quantum | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | `ML-KEM-768`, `ML-KEM-1024` suites (`ML-KEM-512` outside FIPS mode only) |
| hybrid | a classical signature and an `ML-DSA-*` signature, both required: two signatures over the same bytes, or one composite signature (RFC 10073's construction) | a suite whose KEM is a `+` pair, both shared secrets feeding the KDF |

The default class of every use is hybrid. Post-quantum alone and classical alone are offered beside it and are a deployment's or a tenant's recorded choice (section 4), never a default. Everything the stack verifies itself is hybrid. A use that software outside the stack verifies carries what that software accepts, and its class is reported as it is. Those uses are these and no other: a Kubernetes service-account token, whose JOSE algorithms the upstream verifiers fix; a browser's TLS (`browser-channel-authentication`); a proof-of-possession token for an outside login (DPoP, RFC 9449), whose algorithm the outside authorization server accepts; a signed git commit, which git and the forge verify; an ID token for an application or a cloud account outside the stack, in the algorithm its registration names, and `RS256` where it names none (OpenID Connect Core 1.0, sections 3.1.3.7 and 15.1); the Secure Boot keys, which the firmware verifies; a kernel module signature, which the Linux kernel verifies; the certificate of an NTS server, which a time client verifies; a management controller's certificate, which a browser or a management tool verifies; the certificate of an IPsec tunnel, which the IKE program verifies; and an SSH certificate, which the SSH program verifies. The seven uses after the signed git commit are proposed entries: an entry of this list needs the owner's word, and until it is given they are served as the list's rule says and are not yet part of the contract. Each carries the strongest form its verifier accepts and becomes hybrid once that verifier accepts a hybrid. An ID token for an application of the stack, and every access token, is a use the stack verifies itself. A use is added to this list only by an approved change to this page. The hybrid signature has two forms, and the envelope decides which. Where the envelope has room for more than one signature (DSSE, a signed note) it is two signatures over the same bytes, one classical and one ML-DSA, with the signed payload naming both. Where it has room for one (an X.509 certificate, a compact JWS, COSE_Sign1) it is a composite signature, both algorithms in the one signature value: by RFC 10073 for certificates, and by the IETF composite draft for JOSE and COSE at its pinned revision (section 5) for tokens and signed reference values. A composite key is two component keys, which two backends may hold (section 4). Certificates of the internal PKI are hybrid: a composite certificate once the CA issues them (#3946), and until then a classical certificate with a related ML-DSA certificate (RFC 9763, `pq-x509`); a pure ML-DSA certificate is issued where policy sets the post-quantum class, and a certificate in the ITU-T alternative-signature form is verified only. A TLS handshake carries one certificate and the standard library's TLS carries no composite, so a channel carries the hybrid class as a classical handshake certificate and an ML-DSA certificate proven right after the handshake by an exported authenticator (RFC 9261), the two tied by the related-certificate extension (RFC 9763); the post-quantum class is an ML-DSA certificate in the handshake itself (`pq-tls-auth`). The hybrid key-establishment form is an HPKE suite whose KEM combines ML-KEM with an elliptic-curve DH (`DHKEM-X25519+ML-KEM-768`; in a FIPS build `DHKEM-P-256+ML-KEM-768`), and the TLS group `X25519MLKEM768` (`SecP256r1MLKEM768` in a FIPS build). A class with no implementation for a use is reported absent by the discovery verb until its row ships; until then the use is served with its key's algorithm and states its class as it is, never as hybrid.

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
| Signed documents in DSSE: descriptors, policy documents other than the device-share policy, capability and usage records, release statements (use `signed-document`) | signature algorithm (or a hybrid pair) | inside the signed payload and on each signature (section 5) | the hybrid pair `ECDSA-SHA384+ML-DSA-65` (`P-384`), two signatures in one DSSE envelope |
| Seeds (`seed-signing`; use `seed-signature`) | signature algorithm (or a hybrid pair) | inside the signed payload and on each signature (section 5) | the hybrid pair `ECDSA-SHA384+ML-DSA-65`, two signatures in one DSSE envelope |
| Device-share policy statement (`device-policy-document`; use `device-policy-statement`) | signature algorithm (or a hybrid pair) | inside the signed statement, which names it | the hybrid pair `Ed25519+ML-DSA-65`; `Ed25519` or `ML-DSA-65` alone where policy sets that class |
| Reference values (signed CoRIM; use `reference-value`) | signature algorithm (or a hybrid pair, as a composite) | the COSE_Sign1 protected header (`alg`) | the hybrid pair `ECDSA-SHA384+ML-DSA-65` as one composite signature (section 5); `ML-DSA-65`, or `ECDSA-SHA384` on `P-384`, alone where policy sets that class |
| Attestation results and manifest heads (`attestation-results`, `attestation-manifest`; use `attestation-result-signature`, **new**) | signature algorithm (or a hybrid pair, as a composite); the hash of the layer-document, serving-key and previous-head digests (use `manifest-digest`, **new**) | the JWS protected header (`alg`); each digest names its hash | the hybrid pair `ECDSA-SHA384+ML-DSA-65` as one composite signature (section 5); digests `SHA-384` |
| Unit and node certificates | key algorithm and curve; the issuer's signature algorithm | the certificate | the handshake certificate of the classical and the hybrid class: subject key `ECDSA` on `P-256`, issued under the tenant CA's classical chain (`ECDSA`, or RSA where an outside verifier requires it). In the hybrid class the endpoint also holds an `ML-DSA-65` certificate under the pure `ML-DSA` chain of `pq-x509`, related to its handshake certificate (RFC 9763) and proven by the exported authenticator of `pq-tls-auth`. In the post-quantum class the handshake carries the `ML-DSA-65` certificate, which the Go standard library signs with and verifies, and no classical certificate is issued. The tenant CA therefore keeps a classical chain beside the pure `ML-DSA` chain, and a slice that cannot yet give both issues the classical one only and reports the class as classical; the certificates of transports outside `pq-tls-auth` keep the single classical default until a row names theirs. A composite certificate (RFC 10073, #3946) takes the place of the related pair for every certificate no TLS handshake carries once the CA issues them, and for a handshake certificate once the standard library's TLS carries composites |
| Kubernetes service-account tokens | signature algorithm | the token header's `alg`, mapped from the registry | `ECDSA-SHA256` on `P-256`; upstream verifiers fix the JOSE algorithms |
| Transparency-log heads | signature algorithm, more than one allowed | the signed note | hybrid: the log key's classical algorithm, co-signed with `ML-DSA-65` |
| LUKS2 volumes (`luks-key-release`) | cipher, key size, key-derivation function, integrity mode | the LUKS2 header | `aes-xts-plain64`; integrity mode `none`, for every volume. A caller whose storage is outside the trust boundary, as on a confidential node of go-trusted-platform `volume`, names HMAC-SHA-256 (`hmac(sha256)`, go-luks2 `integrity`) itself. The caller names a mode other than `none`: `hmac(sha256)` or `hmac(sha512)` with `aes-xts-plain64`, `aead` with `aes-gcm-random` (refused in FIPS 140-3 mode) |
| Stored secrets and sealed blobs | AEAD | the blob's header | `AES-256-GCM` |
| Contents and records of shared files (`shared-file-keys`; use `shared-file-content`, **new**) | AEAD | the record of the share, and the header of every sealed object | `AES-256-GCM` |
| Key of one shared file (`shared-file-keys`; use `shared-file-key-derivation`, **new**) | key-derivation function | the record of the share | `HKDF-SHA-256` |
| Password and PIN key derivation (`password-key-derivation`, **new**) | key-derivation function and its costs | the parameter record stored beside what the key protects and authenticated with it (`PasswordKeyParams`, `pkg/crypto/kdf`) | `Argon2id` (3 passes, 64 MiB, 4 lanes); in FIPS mode `PBKDF2` with HMAC-`SHA-256` and 600 000 iterations. One hasher (`pkg/crypto/kdf`, through `sdk/go`) derives for every PIN, passphrase and password of the stack, and no other code calls Argon2. A record names its derivation, and a new record follows the mode. In FIPS mode a record that names `Argon2id` is refused with a typed error that names the record and the mode as the reason; nothing converts it, and the record is intact. On the phone the organization's signed policy selects `PBKDF2` (xkey-android); that policy can arrive after records exist, so an `Argon2id` record there is replaced at the next correct PIN or passphrase entry, after which the phone does not use Argon2 |
| Wrapping between keys in the key service | key wrap | the wrapped-key record | `AES_256_KWP`; to an ML-KEM key, the HPKE suite with KEM `ML-KEM-768`, KDF `HKDF-SHA-256` and AEAD `AES-256-GCM` (`pq-kem-wrap`), the suite named in the wrapped-key record and bound into the HPKE `info` input (section 5); `RSAES_OAEP_SHA_256` to an RSA key |
| Signing with a key in the key service (use `key-service-signature`) | signature algorithm | the call, and the key's algorithm name | the key's own algorithm; a call that names no hash signs with `SHA-256` where policy allows it, and otherwise with `ECDSA-SHA384` or the strongest allowed name. Creating or rotating a signing key, signing and verifying are judged under this use |
| Proofs of possession (DPoP, RFC 9449; use `dpop-proof`) | signature algorithm | the proof's JOSE header (`alg`) | `ECDSA-SHA256` on `P-256`, which the outside authorization server accepts (section 2) |
| Encryption keys kept in the key service (`pq-key-surface`; use `key-service-encryption`, **new**) | key-encapsulation suite | the key's algorithm name; the suite in the HPKE `info` input (section 5) | `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` in every build, the form whose classical key a token, a TPM and a phone hold; `DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM` and `DHKEM-P-384+ML-KEM-1024/HKDF-SHA-384/AES-256-GCM` are offered |
| Access tokens and ID tokens (go-quicbaas `pq-everywhere`; uses `access-token-signature` and `id-token-signature`) | signature algorithm (or a hybrid pair, as a composite) | the JWS protected header (`alg`) | the hybrid pair `ECDSA-SHA384+ML-DSA-65` as one composite signature (section 5); an ID token for an application outside the stack as section 2 says |
| Secure Boot images and firmware updates (`secure-boot-keys`; use `secure-boot-signature`, **new**) | signature algorithm and key size | the certificate, and the signature block of the image | what the firmware verifies: `RSA-2048` with `SHA-256`; larger RSA keys and `ECDSA` on `P-256` and `P-384` are offered; reported with its class as it is |
| Kernel modules (`secure-boot-keys`, use of the set `module`; use `kernel-module-signature`, **new**) | signature algorithm and key size | the certificate, and the CMS signature appended to the module | what the Linux kernel verifies: `RSA-4096` with `SHA-256`; smaller RSA keys and `ECDSA` on `P-256` and `P-384` are offered; reported with its class as it is |
| A time server's handshake (go-trusted-platform `nts-server-key`; use `nts-server-authentication`, **new**) | signature algorithm of the server's certificate | the certificate | what a time client verifies (one of the uses that the project owner decided, company ruling 2418), in the strongest form the key's backend holds: `ECDSA` on `P-384`, or on `P-256` in a TPM that has no `P-384`; reported with its class as it is |
| Image signatures, provenance and packages (go-quicbaas `pq-image-admission`, `package-signing`; uses `image-signature`, `provenance-signature` and `package-signature`) | signature algorithm (or a hybrid pair) | inside the signed payload and on each signature (section 5) | the hybrid pair `ECDSA-SHA384+ML-DSA-65`, two signatures in one DSSE envelope |
| IPsec between nodes (go-trusted-platform `pq-everywhere`; uses `ipsec-key-exchange` and `ipsec-authentication`) | the key exchange; the signature algorithm of the tunnel certificate | the IKE proposal; the certificate | key exchange: `P-384` with `ML-KEM-768`; authentication: the strongest form the IKE program verifies (section 2) |
| TLS and QUIC channels | key-exchange group | the handshake | `X25519MLKEM768` first (`SecP256r1MLKEM768` in a FIPS build); a policy may require a hybrid group |
| Channel authentication (`pq-tls-auth`) | the class; the signature scheme of the handshake certificate and of the proof's certificate | the handshake's signature schemes; the exported authenticator's request and its signature (section 5) | hybrid: an `ECDSA` handshake certificate and an `ML-DSA-65` certificate proven by an exported authenticator (RFC 9261); a policy may require post-quantum (an `ML-DSA` certificate in the handshake, no proof) or declare the use classical |
| Browser channel authentication (`pq-tls-auth`) | the signature scheme of the server certificate | the handshake | what the browser's TLS verifies: `ECDSA` on `P-256` today, with the hybrid key-exchange group; no proof, since a browser cannot read the exporter; reported with its class as it is, and a policy may refuse browser links |
| Paired-device channel (`paired-device-link`) | key-exchange group; the signature algorithms of the device attestation transcript and of the exported authenticator | the TLS 1.3 handshake; the transcript; the authenticator's request and its signature (section 5) | the hybrid groups first (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), then `X25519`, `P-256` and `P-384`, of which a FIPS build offers the approved ones; the proof is hybrid: the device attestation key's signature on the transcript and an exported authenticator (RFC 9261) with the phone's `ML-DSA-65` key. A phone whose TLS has no hybrid group negotiates a classical group, and a policy that requires post-quantum refuses it |
| Browser channel (go-xkey `autofill`) | key-encapsulation suite; the signature algorithm of the extension's identity | the extension's offer and the desktop's choice, both bound into the session (section 5); the identity's record | a hybrid suite where the browser has ML-KEM (`DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM`; FIPS build: `DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM`), otherwise the first classical suite of the offer that policy allows; the identity keeps `Ed25519`, with `ECDSA` on `P-256` or `P-384` and a post-quantum algorithm offered where the browser has one. A browser without ML-KEM is classical, and the pairing screen says so |

A row or contract that uses one of these says "algorithms are negotiated per the cryptographic agility contract; default: X" and nothing more about algorithms.

**Defaults in code today.** The use table of `pkg/cryptoagility` (`use.go`; `Choose` reads it and `TestUseDefaults_Contract` pins it) still holds classical defaults: `ECDSA-SHA384` for `signed-document`, `seed-signature`, `reference-value` and `ipsec-authentication`, `Ed25519` for `device-policy-statement`, and `DHKEM-P-256/HKDF-SHA-256/AES-256-GCM` for the key release wrap. The uses for tokens, images, provenance and packages hold the hybrid pair, and `ipsec-key-exchange` holds `P-384` and `ML-KEM-768` as two names; go-xkms makes nothing under these. `channel-key-exchange` holds the hybrid group `X25519MLKEM768`, and `SecP256r1MLKEM768` in FIPS 140 mode; no server or client applies it to its connections yet. The transparency-log co-signature, the paired-device channel, the browser channel and the password and PIN key derivation are not uses of that table yet. Until the slices named here land, a call that states no preference gets those classical names, even where policy allows the default this table gives. The document or manifest states the class of what it produced as classical (section 4). The slice that implements `device-policy-document` signs the statement with `Ed25519` until `pq-signer` gives the pair, and the statement states its class as classical until then. Each default of this table that differs from the use table is a step of the slice that first implements its names, made in the same change as that code. `pq-envelopes` has split `signed-document` into the four uses of this table and added the uses for key-service signatures, proofs of possession, tokens, images, provenance, packages and IPsec; it adds `attestation-result-signature` and `manifest-digest`, adds the composite algorithms of section 5, sets the defaults to the ones above, and updates `TestUseDefaults_Contract`. `pq-kem-wrap` adds the hybrid suites to the identifier table and sets the key release default and the ML-KEM key-service wrap. `pq-key-surface` adds `key-service-encryption`. `pq-tls-auth` adds the channel group and channel authentication as uses. `paired-device-link` adds the paired-device channel and the browser channel as uses. The change that makes every PIN and passphrase derive through the one hasher (#3957) adds the password and PIN key derivation as a use. No earlier slice changes a default of the use table.

**What is judged under each signature use today.** `Sign`, `Verify`, `GenerateKey` and `RotateKey` are judged under `key-service-signature`, so a policy on `signed-document` does not limit what a tenant signs for itself. The CA key is judged by the uses it signs under, `certificate-issuer-signature` and `transparency-log-signature`: a policy write that would leave it no signature under either is refused. `signed-document` covers the DSSE documents. Until the slices that move them land, the code still judges reference values, the device-share policy statement and the configured algorithm of attestation results under `signed-document` too, and a policy on `reference-value`, `device-policy-statement`, `seed-signature` or `dpop-proof` is stored but limits nothing.

## 4. Policy

- **Supported set**: what the build and its backends report.
- **Operator policy** (**new**, a cluster-wide document): per use, an allow-list of names and a minimum strength (security bits; minimum RSA modulus; minimum hash output). The operator may also require a class for a use, for example hybrid for signed documents. It sets the deployment's default class, hybrid unless changed.
- **Tenant policy** (**new**, a tenant document): the same shape. It can only narrow the operator's set; a tenant policy naming something the operator's does not allow is refused at write. It may declare a use classical-only for that tenant, unless the operator policy requires a class for that use. For xkey the tenant policy is the organization's signed policy, and for a single user the user's own setting. It sets the tenant's default class, hybrid unless changed, within what the operator policy allows.
- **Default class and the class of one use** (**new**): every use follows the tenant's default class, or the deployment's where the tenant sets none. A policy may set the class of one use by itself (classical, post-quantum or hybrid) and, within the class, the algorithm that is that use's default. Where the operator policy requires a class for a use, a tenant policy that sets another class for it is refused at write. Setting a default class, or the class of one use, to classical is the declaration the rule "classical-only is explicit" below asks for, for every post-quantum capable use it covers, and is refused where that rule refuses the declaration; setting post-quantum alone is a recorded choice of the same standing. Each such write is audited with the identity that made it, and the manifest states the deployment's default class, the tenant's, and every use set apart from them.
- **Where the class settings are held** (**new**): go-qrdb declares them as cluster keys of its configuration system (`pq-key-delivery`): `crypto.class`, the deployment's default class, and `crypto.required_class`, the class no use and no tenant goes below. A layer above registers the class of its own uses as keys of the same registry. A tenant's default class is `crypto_class` on its go-qrdb tenant record. The operator policy and the tenant policy read and write the class there and hold no copy; the allow-lists, the minimum strengths and the class an operator requires for one use are the policy documents' own. A deployment of go-qrdb without go-xkms has the same settings.
- **Policy set** for a use: supported, filtered by operator policy, filtered by the tenant policy in force. It is a property of the deployment and the tenant, fixed when a policy is written, and depends on no key or call.
- **Allowed set** for a call: the policy set of the call's use and the caller's tenant, filtered by the key's own algorithm.
- **FIPS mode**: go-xkms keeps no approved list of its own. In a FIPS build the Go Cryptographic Module refuses non-approved algorithms, so they are absent from the supported set; a primitive implemented outside that module refuses in FIPS mode itself (`ML-KEM-512`), and no algorithm outside the approved set is ever a default.
- **Classical-only is explicit**: the rule applies to a use for which the build implements at least one post-quantum or hybrid name. That happens once the row that adds such a name for the use has shipped in the build's code, whether or not a configured backend declares the name. Such a use is *post-quantum capable*. With no operator policy, the policy set of such a use holds those names wherever a configured backend declares them. Classical-only is a property of the policy set, never of one call's allowed set: a post-quantum capable use whose policy set holds no post-quantum or hybrid name is classical-only, and only a declaration makes it so: the operator policy's for that use, or, for one tenant, that tenant's policy where the operator policy requires no class for the use. Every operator or tenant policy write, whatever it changes (an allow-list, a minimum strength, a required class, the retirement of an algorithm), is checked against the complete policy set it would leave for each post-quantum capable use; a write that would leave such a use classical-only is refused unless the operator policy declares that use classical-only, or the write is a tenant policy that declares it for that tenant while the operator policy requires no class for the use; a tenant's declaration against a required class is refused at write. Each declaration is audited with the identity that made it. The policy set is filtered from the supported set, and the supported set from the configured backends, so a backend configuration alone can empty it. A deployment whose configured backends declare no post-quantum or hybrid name for a post-quantum capable use is classical-only by configuration and gets the same refusal; a fresh deployment on a classical-only cloud KMS or HSM is such a deployment. go-xkms therefore runs the check at every start, the first one included, and at each change of the supported set (a new build, a backend added, removed or reconfigured, FIPS mode switched on). It recomputes the policy set of every post-quantum capable use. A use whose policy set holds no post-quantum or hybrid name, while neither the operator policy nor, for a tenant's set, that tenant's policy declares it classical-only, is refused with an error naming the use: the service does not start, or the backend change is refused. The refusal holds until the operator policy is amended or a backend that declares such a name is configured. The first start needs no earlier state for this, because what the build implements is compiled into the binary, not reported by a backend. A build that implements fewer names than an earlier one would otherwise make a use stop being post-quantum capable unnoticed. go-xkms therefore keeps, in the cluster store beside the operator policy, the set of uses that any build it has run found post-quantum capable: a start adds to it and nothing removes from it. A start whose build implements no post-quantum or hybrid name for a use in that set is refused the same way unless the operator policy declares that use classical-only. Both checks and the recorded set are steps of the slice that implements the policy set; no code does them yet. A use that is not post-quantum capable and not in the recorded set is not classical-only by policy: a symmetric use such as an AEAD, an AES key wrap or a LUKS2 cipher; a use whose outside format fixes a classical algorithm, such as Kubernetes service-account tokens; a use whose post-quantum row has not shipped in the build. Its policy needs no declaration and is accepted at write, and the attestation manifest reports it as having no post-quantum or hybrid name in the build. A call whose allowed set holds no post-quantum or hybrid name only because its key's algorithm is classical (a signature with an existing `ECDSA` key, a wrap to an RSA key) is not classical-only and needs no declaration: the policy set still holds post-quantum or hybrid names, the call is served with its key's algorithm, and the document or manifest states the class of what it produced as classical. The manifest states every classical-only use, and a tenant's manifest states that tenant's declarations. Accepting a classical-only peer is not a classical-only deployment; a policy that requires a class refuses such a peer (section 5).
- **Reporting the class**: every signed document, certificate and attestation result states the class (classical, post-quantum, hybrid) of each signature it carries. The attestation manifest's properties layer states, per signature, the algorithm, the class, the key backend and whether the key is hardware-rooted, and for a hybrid the backend and rooting of each of its two keys; and, per transport (TLS and QUIC channels), the negotiated key-exchange group. A paired device's record states the class of its link: the negotiated group and the proof's algorithms. Hardware-rooted classical evidence (a TPM quote or a TEE report signed with a classical key) is reported the same way, with its class stated as classical, never left out or counted as post-quantum.
- **Where the keys of a hybrid live** (**new**): each component key is held by the strongest backend that declares its algorithm. The classical key is created in the hardware backend the tenant's keys use (a TPM, an HSM, a PKCS#11 token, a cloud HSM, a phone's secure element). The ML-DSA key is created in the same backend where that backend declares ML-DSA, and otherwise in the software backend, wrapped under a key of the hardware backend so that it opens only where that hardware is. A tenant may place both in software. A hybrid or composite signer takes two key handles, which may name two backends (`pq-signer`). Each key's backend, its storage class and whether it is hardware-rooted are reported per key (`key-custody-claims`) and per signature, so a hybrid whose ML-DSA key is in software is never reported as hardware-rooted in both halves. When a backend comes to declare ML-DSA, the ML-DSA key moves into it by key rotation (`key-management`), and the default class stays hybrid.
- **What a stored policy holds today** (`Policy` and `UsePolicy`, `pkg/cryptoagility/policy.go`): per use, the allow-list, the three minimums, the required class and the retired names. It has no field yet for a default class, for the default algorithm of one use, or for a classical-only declaration.
- A default outside the allowed set is replaced by the strongest allowed name for that use; if none is allowed the call fails with `ErrNoAllowedAlgorithm` (**new**), never with a weaker choice.

## 5. Negotiation and downgrade protection

1. The initiator sends an ordered offer list for each parameter; an absent list means "the default".
2. The responder picks the first offered name in its allowed set and returns it. No common name is `ErrNoAllowedAlgorithm`.
3. The offer list and the choice are inside what is authenticated: in the binding digest of an evidence-bearing call, in the signed payload of a signed document, in the `info` input of a key-encapsulation suite, in the handshake transcript of a channel. Changing either breaks the signature, the digest or the decryption.
4. A verifier checks the identifier it reads against its own policy before it uses the algorithm, and refuses an algorithm outside it even when the signature would verify.
5. A signed document names its signature algorithm (or hybrid pair) in the signed payload, and each signature names its key and key version. A hybrid document is valid only when every signature of the pair verifies. Removing one signature of a pair is detected because the payload names both. A composite signature is one value under one algorithm identifier that names both algorithms, and it is valid only when both of its components verify.
6. An identifier in an unauthenticated position (a header outside the signature, an annotation the storage operator can edit) is a hint only and is checked against the authenticated copy.

Envelopes are formats, not algorithms. go-xkms supports these, each for its own use, and none is negotiated against another:

| Envelope | Used for | Algorithms it carries today |
|---|---|---|
| DSSE over a JSON payload, an in-toto statement among them (`pkg/signing/dsse`) | image signatures and attestations (`pkg/image`), trust-root lists (`pkg/attestation/truststore`); the default envelope for every signed document of the stack | `RSA`, `ECDSA`, `Ed25519` keys; `ML-DSA-*` keys and hybrid pairs (one signature each in the envelope's list) with `pq-envelopes` |
| COSE_Sign1 (`pkg/attestation/refvalue`) | signed CoRIM reference values, as the format requires | the COSE algorithm of the signer's key, `ML-DSA-*` and the composites included with `pq-envelopes`; one signature, so a hybrid is carried as a composite |
| COSE_Sign (`pkg/signing/cose`, `cose-sign-envelopes`) | a caller's own payload, signed on its request with keys of the key service; not a document of the stack | one signature for each key, the COSE algorithm of the key and `ML-DSA-*` included; a hybrid is two signatures. The payload is the caller's and names no algorithm, so the reader names the signers it requires, a hybrid signer by both its keys |
| JWS | ACME requests; service-account tokens through the external signer; attestation results and manifest heads | the JOSE algorithm of the key; `ML-DSA-*` and the composites with `pq-envelopes`. A compact JWS has one signature, so a hybrid is carried as a composite |
| C2SP signed note (`pkg/ca/checkpoint`) | transparency-log heads | classical keys and `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| X.509 | certificates | the profile's key policy; `ML-DSA-*` certificates; composite certificates (RFC 10073) with #3946; alternative-signature certificates are verified only |

A use whose format is fixed by an outside standard (CoRIM, ACME, Kubernetes tokens, log checkpoints) keeps that envelope. Every other signed document of the stack uses DSSE.

An envelope with its own algorithm registry carries that registry's value for an ML-DSA signature, mapped to the canonical name by the one table of section 1 (`ToRegistry` and `FromRegistry`, `pkg/cryptoagility/registry.go`). A verifier reads the value from the authenticated position (the COSE protected header, the JWS protected header, the certificate's signature algorithm) and refuses a value the table does not map:

| Envelope | Field | `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87` |
|---|---|---|---|---|
| COSE_Sign1 (IETF ML-DSA for JOSE and COSE) | protected header `alg` (label 1) | `-48` | `-49` | `-50` |
| JWS (IETF ML-DSA for JOSE and COSE) | protected header `alg` | `"ML-DSA-44"` | `"ML-DSA-65"` | `"ML-DSA-87"` |
| X.509 (NIST CSOR) | `signatureAlgorithm` and the subject key's algorithm | `2.16.840.1.101.3.4.3.17` | `2.16.840.1.101.3.4.3.18` | `2.16.840.1.101.3.4.3.19` |
| TLS (IANA SignatureScheme) | the handshake's CertificateVerify, and the exported authenticator of `pq-tls-auth` | `0x0904` | `0x0905` | `0x0906` |
| DSSE | none: DSSE has no algorithm field | the canonical name in the signed payload | the canonical name in the signed payload | the canonical name in the signed payload |

A hybrid pair in a one-signature format is carried under that format's composite identifier, mapped to the canonical pair by the same table. The X.509 identifiers are RFC 10073's. The JOSE names are those of `draft-ietf-jose-pq-composite-sigs`, pinned at revision 06; that revision requests its COSE values and none is assigned, so the COSE value is the one the pinned revision states, and the pin moves only by a change to this page. `pq-envelopes` adds the entries; none is in `pkg/cryptoagility/registry.go` yet:

| Canonical pair | X.509 `signatureAlgorithm` (RFC 10073) | JWS `alg` (pinned revision) | COSE `alg` (pinned revision) |
|---|---|---|---|
| `ECDSA-SHA256+ML-DSA-44` (`P-256`) | `id-MLDSA44-ECDSA-P256-SHA256` | `"ML-DSA-44-ES256"` | per the pinned revision |
| `ECDSA-SHA384+ML-DSA-65` (`P-384`) | `id-MLDSA65-ECDSA-P384-SHA512` | `"ML-DSA-65-ES384"` | per the pinned revision |
| `ECDSA-SHA384+ML-DSA-87` (`P-384`) | `id-MLDSA87-ECDSA-P384-SHA512` | `"ML-DSA-87-ES384"` | per the pinned revision |
| `Ed25519+ML-DSA-65` | `id-MLDSA65-Ed25519-SHA512` | `"ML-DSA-65-Ed25519"` | per the pinned revision |

A composite key in JOSE is of the key type `AKP`, as an ML-DSA key is. A TLS handshake has no composite scheme in the standard library; `pq-tls-auth` states what a channel carries until it has.

An ML-DSA public key in COSE and JOSE is of the key type `AKP` (COSE `kty` 7, JOSE `kty` `"AKP"`) of the same draft; the table holds this key type for all three names, so the key's `alg`, not its `kty`, says which one it is. No COSE or JOSE ML-DSA key is produced or accepted yet. A DSSE signature names the signer's key and key version in its `keyid`, and the signed payload names the algorithm or hybrid pair (step 5 above).

**DSSE in code today.** `pkg/signing/dsse` signs with one key and one algorithm: ECDSA, Ed25519, RSA or ML-DSA-65. The payload names it in the top-level member `signatureAlgorithm`; an in-toto statement carries it beside `predicateType`. Verification takes only that name from the payload before the signature verifies, checks it against the key and the policies (`cryptoagility.PermitVerify`), and takes the digest and the RSA padding from it. A name that is unknown, does not fit the key, or stands there twice or in another spelling is refused. The caller gives the `keyid` when it signs and gets the one of the verified signature back; no signature covers it. `pkg/image` writes the unpadded base64url SHA-256 of the signer's DER public key (SPKI) as the `keyid`: each version of a key has a public key of its own, so it names the key and its version. A payload without the member is refused unless the caller names the algorithms to try for it; one for a key of another type is passed over. Two callers do: `pkg/image`, for cosign's attestations and older ones (the key's own algorithm, `SHA256-RSA` for RSA, and `ECDSA-SHA256` on every curve), and the trust-root lists (the key's own algorithm, `SHA256-RSA-PSS` for RSA). A payload that has the member is never judged by that older rule.

## 6. Retiring an algorithm

1. The operator or tenant removes the name from policy for new use, and may keep it for verification for a stated grace period; with no grace stated, verification stops with use. For stored data that go-qrdb protects, an entry of its key `crypto.retired` always states the end, `verify_until`: an entry without one is refused at write, and an end that is not in the future stops reading at once.
2. Existing material moves through the rotation paths that already exist: a new key version by key rotation (`key-management`, `key-version-cas`); named data keys rewrapped (`kms-dek-lifecycle`); certificates reissued at renewal (`acme-issuance`, with the unit lifetimes of `attested-workload-identity`); image layer keys rewrapped without re-encrypting layers (`image-key-wrap`); a volume's keyslot credential changed (`luks-key-release`); images re-signed (`image-signing`); reference values and release statements re-signed by the tenant's signing key (`release-signing-key`).
3. A report (**new**) lists, per tenant, the keys, certificates, wrapped keys and signed documents that still depend on a retired name, so retirement has an end. Each tenant reads its own. The operator reads the system tenant's, and for every other tenant only its name and whether it is clear, still depends on the name, or waits. A sealed tenant waits and is never shown as clear; its part is done at its next opening, and the retirement is not complete before that.
4. After the grace period a document or ciphertext under the retired name is refused with `ErrAlgorithmRetired` (**new**), for every caller. A tenant that was sealed when the period ended may, at its opening, have its own rewrap and rotation jobs open that material once more to move it to an allowed name. An image signature is judged at the time of the check, not at the time it was made.

**A signature form that follows a draft** (a hybrid's component names, prehash and wire form) carries the pinned revision in its identifier. From the version 1 freeze a new revision is a new name beside the earlier one; a verifier reads both, and the earlier name is retired by the steps above, no sooner than the next major version and two minor releases.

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
