# Key Management — CLI

> **Status: NORMATIVE** · Feature: `key-management` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. Command groups covered here: `key`, `backends`,
`algorithms`. Source: `cmd/xkmsctl/key.go`, `cmd/xkmsctl/root.go`,
`cmd/xkmsctl/algorithms.go`, `cmd/xkmsctl/backends.go`,
`cmd/xkmsctl/key_version.go`, `cmd/xkmsctl/key_ota_image.go`.

## Global flags

Registered on the root command (`cmd/xkmsctl/root.go`), available to every verb.

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--config` | string | — | Config file path |
| `--backend` | string | `software` | Backend to operate against |
| `--key-dir` | string | `xkms-data/keys` | Key directory for file-based backends |
| `--output`, `-o` | string | `text` | Output format (`text`, `json`) |
| `--verbose`, `-v` | bool | `false` | Verbose logging |
| `--transport` | string | `unix` | `rest`, `grpc`, `quic`, `mcp`, `unix`, `embedded` |
| `--server`, `-s` | string | — | Server address |
| `--tls-cert` / `--tls-key` / `--tls-ca` | string | — | Client mTLS material |
| `--token` | string | — | JWT bearer token |
| `--spki-pin` | string | — | SPKI pin for the server certificate |
| `--so-pin` | string | — | Security-officer PIN |
| `--pkcs11-module` | string | — | Path to the Cryptoki `.so` |
| `--pkcs11-slot` | int | `0` | PKCS#11 slot |
| `--pkcs11-pin` | string | — | PKCS#11 user PIN |

`--transport embedded` runs the whole keystore in-process with no server. Every
verb below works embedded.

## `xkmsctl backends` / `xkmsctl algorithms`

| Verb | Args | Purpose |
|---|---|---|
| `backends list` | — | List configured backends |
| `backends info <backend>` | backend id | Backend detail and capabilities |
| `algorithms` | — | Algorithm vocabulary the server accepts |

```
xkmsctl --transport rest --server https://kms.example.com:8443 backends list -o json
```

## `xkmsctl key`

### `key generate <key-id>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--key-type` | string | `tls` | no — one of `tls`, `signing`, `encryption`, `symmetric` |
| `--algorithm` | string | `""` | for symmetric — `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm` |
| `--key-algorithm` | string | `rsa` | no — `rsa`, `ecdsa`, `ed25519` |
| `--key-size` | int | `2048` | no — 128/192/256 for AES, 2048+ for RSA |
| `--curve` | string | `P-256` | no — `P-256`, `P-384`, `P-521` |
| `--exportable` | bool | `false` | no — allow export |
| `--sensitive` | bool | `false` | no — never release the plaintext (PKCS#11 `CKA_SENSITIVE`); the key may still be wrapped out if `--exportable` |
| `--tpm-policy` | string | `""` | no — TPM policy a `tpm2` key is bound to (default: the built-in platform policy); see [`../tpm-policies/cli.md`](../tpm-policies/cli.md) |

```
xkmsctl key generate web-tls --key-algorithm ecdsa --curve P-384 --backend tpm2
```

A name in use in the backend is refused, whatever the existing key's
algorithm. `key rotate` replaces a key's material and keeps its name.

### `key list` / `key get <key-id>` / `key delete <key-id>`

`get` and `delete` take `--key-type` (default `tls`). `delete` schedules the
deletion: the key can no longer be used, and its material is destroyed when
the default window of 30 days ends. There is no verb to cancel a deletion; use
the API ([`../key-policy-and-crypto/engineering.md`](../key-policy-and-crypto/engineering.md#scheduled-deletion)).

```
xkmsctl key list --backend pkcs11
xkmsctl key get web-tls -o json
xkmsctl key delete web-tls --key-type tls
```

### `key sign <key-id> <data>` / `key verify <key-id> <data> <signature>`

Both take `--hash` (default `sha256`; `sha256`, `sha384`, `sha512`).
`verify` also takes `--key-version` (default `0`: every enabled version,
newest first).

```
xkmsctl key sign web-tls "$(cat payload.b64)" --hash sha384
xkmsctl key verify web-tls "$(cat payload.b64)" "$SIG" --hash sha384
```

### `key encrypt <key-id> <plaintext>` / `key decrypt <key-id> <ciphertext>`

Symmetric AEAD. `encrypt` takes `--aad`; `decrypt` takes `--aad`, `--nonce`
(base64, required for symmetric), `--tag` (base64, required for symmetric),
and `--key-version` (default `0`: chosen by the server; required for AES-CBC
and RSA PKCS#1 v1.5 once a key has several enabled versions). For an RSA key,
`decrypt` also takes `--padding` (`oaep`, the default, or `pkcs1v15`, which
needs `crypto.allow_legacy_key_wrap` on the server) and `--hash` (default
`sha256`, matching `encrypt-asym`).

```
xkmsctl key encrypt vault-dek "s3cret" --aad tenant=acme
xkmsctl key decrypt vault-dek "$CT" --nonce "$NONCE" --tag "$TAG" --aad tenant=acme
```

### `key encrypt-asym <key-id> <plaintext>`

RSA-OAEP. `--hash` (default `sha256`).

```
xkmsctl key encrypt-asym rsa-transport "hello" --hash sha256
```

### `key rotate <key-id>`

`--key-type` (default `tls`). Creates the key's next version, with the same
algorithm and attributes, under the same ID and makes it current; earlier
versions stay enabled. `key versions`, `key version enable|disable|retire`
and `key rotate-all` manage versions (`cmd/xkmsctl/key_version.go`): see
[`../tpm-policies/cli.md`](../tpm-policies/cli.md), "Key versions", and
[api.md](api.md#key-versioning).

| Verb | Arguments |
|---|---|
| `key versions` | `<key-id>` |
| `key version enable` / `disable` / `retire` | `<key-id> <version>` |
| `key version enable-all` / `disable-all` | `<key-id>` |
| `key rotate-all` | none: rotates every key of the tenant |

```
xkmsctl key rotate web-tls --key-type tls
```

### `key import <key-id> <wrapped-key-file>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--key-type` | string | `""` | **yes** — `rsa`, `ecdsa`, `ed25519`, `aes` |
| `--key-size` | int | `0` | required for `rsa` (2048, 3072, 4096) |
| `--aes-key-size` | int | `0` | required for `aes` (128, 192, 256) |
| `--curve` | string | `""` | required for `ecdsa` |
| `--hash` | string | `""` | signing hash to associate |
| `--partition` | string | `""` | backend partition |
| `--exportable` | bool | server default when omitted | `--exportable=false` imports non-extractable material; omitted, `aes` is exportable and the others are not |
| `--sensitive` | bool | `false` | CKA_SENSITIVE: the plaintext is never released |

```
xkmsctl key get-import-params imported-signer --output params.json
xkmsctl key wrap plain.key params.json wrapped.bin
xkmsctl key import imported-signer wrapped.bin --key-type rsa --key-size 3072
```

A name in use in the backend is refused, whatever the existing key's
algorithm.

### `key export <key-id> <output-file>`

`--algorithm` (default `RSAES_OAEP_SHA_256`). Fails on a non-exportable key.

### `key export-material <key-id>`

`--output` writes raw bytes at mode 0600. Refused for `sensitive` keys.

### `key copy <key-id> <dest-key-id>`

`--dest-backend` (default `software`), `--dest-keydir`,
`--algorithm` (`RSAES_OAEP_SHA_256`).

```
xkmsctl key copy web-tls web-tls-backup --dest-backend software
```

A `<dest-key-id>` in use in the destination backend is refused, whatever the
existing key's algorithm.

The copy takes its algorithm, size, curve, hash and partition from the source
key, on every transport. There is no `--key-type`, `--key-algorithm`,
`--key-size` or `--curve` flag. The source backend must support
export and the destination backend import; a missing half is refused with
`501` / `Unimplemented` naming it (`key import not supported` for the
destination). A source key whose
RSA modulus is smaller than 2048 bits is refused with `400` /
`InvalidArgument` before any material is exported (go-xkms#1223). See
[engineering.md](engineering.md) §"Key lifecycle RPCs resolve inside the
caller's tenant".

### `key get-import-params <key-id>`

`--key-type` (`tls`), `--key-algorithm` (`rsa`), `--key-size` (`2048`),
`--curve` (`P-256`), `--algorithm` (`RSAES_OAEP_SHA_256`), `--output` (JSON file).

### `key wrap <key-material-file> <params-file> <output-file>` / `key unwrap <wrapped-key-file> <params-file> <output-file>`

Client-side wrapping against import parameters. Prefer the by-ID pair below
when both keys are already in the service — it never materialises plaintext.

### `key wrap-by-id <target-key-id>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--wrapping-key` | string | — | **yes** — KEK key ID |
| `--wrapping-backend` | string | `--backend` | no |
| `--target-backend` | string | `--backend` | no |
| `--algorithm` | string | `AES_KEY_WRAP` | no |
| `--output` | string | — | write wrapped bytes, mode 0600 |

### `key unwrap-by-id <new-key-id>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--wrapped-file` | string | — | **yes** |
| `--unwrapping-key` | string | — | **yes** |
| `--unwrapping-backend` | string | `--backend` | no |
| `--target-backend` | string | `--backend` | no |
| `--algorithm` | string | `AES_KEY_WRAP` | must match the wrap |
| `--key-type` | string | `symmetric` | no |
| `--key-size` | int | `256` | no |
| `--curve` | string | `""` | for ECDSA |
| `--exportable` | bool | `false` | no |

```
xkmsctl key wrap-by-id tenant-dek --wrapping-key master-kek --output dek.wrapped
xkmsctl key unwrap-by-id tenant-dek-restored --wrapped-file dek.wrapped \
    --unwrapping-key master-kek --key-type symmetric --key-size 256
```

A `<new-key-id>` in use in the target backend is refused, whatever the existing
key's algorithm.

### `key attest <key-id>`

`--nonce` (base64; random 32 bytes when omitted), `--output` (JSON file).
Meaning is backend-specific.

```
xkmsctl key attest node-idevid --backend tpm2 --output attestation.json
```

### `key derive-ecdh <key-id>`

| Flag | Type | Default | Required |
|---|---|---|---|
| `--peer-key` | string | — | **yes** — peer public key file (DER or uncompressed point) |
| `--kdf` | string | `HKDF` | `HKDF`, `SP800-108-COUNTER`, `SP800-108-FEEDBACK`, `SP800-56A`, `X963` |
| `--kdf-hash` | string | `SHA-256` | `SHA-256`, `SHA-384`, `SHA-512` |
| `--salt` | string | — | base64 |
| `--info` | string | — | context string |
| `--label` | string | — | SP 800-108 domain separation |
| `--length` | int | `32` | derived bytes |
| `--output` | string | — | write derived key, mode 0600 |

```
xkmsctl key derive-ecdh session-ec --peer-key peer.der --kdf HKDF --length 32
```

### `key ota-image create | rotate | export | sign`

These verbs manage the ES256 key that signs a trusted-firmware board's OTA
images. Each board has one key, `ota-image-<board-id>`. A board id is 1-63
characters of `a-z`, `0-9` and single inner hyphens
(`cmd/xkmsctl/key_ota_image.go:30-38`). The rules are in
[engineering.md](engineering.md#per-board-ota-image-keys).

| Verb | Arguments | Flag | Type | Default |
|---|---|---|---|---|
| `key ota-image create <board-id>` | board id | `--algorithm` | string | `ES256` (the only value accepted) |
| `key ota-image rotate <board-id>` | board id | `--algorithm` | string | `ES256` |
| `key ota-image export <board-id>` | board id | none | | |
| `key ota-image sign <board-id> <image-file>` | board id, image file | `--digest` | bool | `false` |

The flags are defined at `key_ota_image.go:184-188`.

- `create` prints the new key ID.
- `rotate` creates the next version and makes it current. Images signed
  with the previous version still verify. It prints the key ID and the
  current version. When the key has a certificate, it warns that the
  certificate still certifies the previous version and must be re-issued
  (`key_ota_image.go:147-158`).
- `export` prints the public half of the current version: the key ID, the
  board ID, the version, the raw 64-byte X||Y point in hex (what a board
  flashes to verify its images) and the COSE_Key in base64; `-o json`
  prints the `key_id`, `board_id`, `version`, `raw` and `cose_key` fields
  (`key_ota_image.go:73-91`, `:160-169`). A board without a key exits 1
  with `failed to export the OTA image public key` and the server's
  not-found reason (`errors.go:877`).
- `sign` signs the file with the current version and prints the base64
  ES256 signature and the version. The signature is the RFC 9053 §2.1
  fixed-width `r || s`, 64 bytes; `key sign` and every other
  verb still print ASN.1 DER. With `--digest`, the file holds the
  image's SHA-256 digest, not the image (`key_ota_image.go:92-119`).

```
xkmsctl key ota-image create cm4 --backend software
xkmsctl key ota-image rotate cm4 --backend software
xkmsctl key ota-image export cm4 --backend software
xkmsctl key ota-image sign cm4 firmware.bin --backend software
```

xkmsd validates the board id and the algorithm. When it refuses a request,
the verb exits 1 and prints the typed error: `failed to create the OTA
image key`, `failed to rotate the OTA image key` or `failed to sign the OTA
image`, followed by the server's reason (`cmd/xkmsctl/errors.go:865`,
`:869`, `:881`). When `sign` cannot read the image file, it exits 1 with
`failed to read data file` and sends nothing (`errors.go:786`,
`key_ota_image.go:110-114`).

## Exit codes

`0` success; non-zero on any error, with the typed error rendered to stderr.
`-o json` puts the structured result on stdout so it can be piped.

## Parity coverage

`cli.md` and the integration parity definitions are two views of one surface.
Definitions exist today in `test/integration/api/commands/commands.go` for
`key-generate-rsa`, `key-generate-ecdsa`, `key-generate-ed25519`,
`key-generate-symmetric-exportable`, `key-generate-symmetric-sensitive`,
`key-generate-tpm2`, `key-list`, `key-get`, `key-delete`, `key-sign`,
`key-verify`, `key-get-import-params`, `key-wrap`, `key-unwrap`,
`key-import`, `key-export`, `key-import-exported`, `key-attest`,
`key-policy`, `key-rotate`, `key-rotate-all`, `key-versions`,
`key-version-enable`, `key-version-disable`, `key-version-enable-all`,
`key-version-disable-all`, `key-version-retire`, `backends-list`,
`version`.
`algorithms` is defined in `commands_platform.go` beside it.

**Defect (parity suite is behind):** `key encrypt`, `key decrypt`,
`key encrypt-asym`, `key export-material`, `key copy`, `key wrap-by-id`,
`key unwrap-by-id`, `key derive-ecdh`, `key ota-image create`,
`key ota-image rotate`, `key ota-image export`, `key ota-image sign` and
`backends info` have no `CommandDefinition`. Adding them is mechanical — extend the table and the
runner picks them up on all protocols.
