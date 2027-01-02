# Symmetric Encryption & AEAD — CLI

> **Status: NORMATIVE** · Feature: `symmetric-aead` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. Symmetric keys share the generic `key` command group with
every other key type; there is no separate `xkmsctl symmetric` group.
Sources: `cmd/xkmsctl/key.go`.

Global flags — including `--backend`, `--transport`, `--server`, `--token` —
are documented in
[`../key-management/cli.md`](../key-management/cli.md) §Global flags.

## `key generate` — symmetric keys

```
xkmsctl key generate <key-id> --key-type symmetric [--algorithm <alg>] [--key-size <bits>]
```

| Flag | Default | Notes |
|---|---|---|
| `--key-type` | `tls` | help text: `"Key type (tls, signing, encryption, symmetric)"`; pass `symmetric` |
| `--algorithm` | `""` | help text: `"Algorithm (aes-128-gcm, aes-192-gcm, aes-256-gcm)"` — see below, the server accepts more than the help text lists |
| `--key-size` | `2048` | for symmetric keys, bits (128/192/256); give it whenever `--algorithm` is empty, see below |
| `--exportable` | `false` | CKA_EXTRACTABLE-equivalent |
| `--sensitive` | `false` | never release plaintext (PKCS#11 CKA_SENSITIVE); independent of `--exportable` |

`--algorithm`'s help text lists only the three AES-GCM sizes, but the server
also accepts `chacha20-poly1305` and `xchacha20-poly1305`
(`ParseSymmetricAlgorithm`, `pkg/xkms/servicer_key.go:2262`) — see
[`engineering.md`](engineering.md) for the full algorithm table. With a cipher
name the server does not read `--key-size`.

If `--algorithm` is left empty when `--key-type symmetric` is given, the CLI
sends the name `symmetric` and the server picks the AES-GCM size from
`--key-size` (`cmd/xkmsctl/key.go:116-142`). The flag's default, 2048, is not
an AES size, so the server refuses the request: pass `--key-size` 128, 192 or
256, or name the cipher.

```
xkmsctl key generate my-secret --key-type symmetric --algorithm aes-256-gcm
xkmsctl key generate my-secret --key-type symmetric --key-size 128
xkmsctl key generate my-secret --key-type symmetric --algorithm chacha20-poly1305
```

## `key encrypt` / `key decrypt`

```
xkmsctl key encrypt <key-id> <plaintext> [--aad <string>]
xkmsctl key decrypt <key-id> <ciphertext-base64> [--aad <string>] [--nonce <base64>] [--tag <base64>] [--key-version <n>]
```

(`cmd/xkmsctl/key.go:450`, `:521`; flags registered at
`key.go:2043-2051`.) `key decrypt` base64-decodes its `<ciphertext>`
positional argument and the `--nonce`/`--tag` flag values before sending the
request.

`key encrypt` prints the key version that encrypted. `--key-version` decrypts
with that version; without it the server tries each enabled version. `key
decrypt` also has `--padding` and `--hash`, which apply to RSA keys only.

**The CLI exposes only the default AEAD path.** There is no `--mode`,
`--iv`, or `--tag-size` flag on either command — `EncryptRequest.Mode`/`.IV`/
`.TagSize` and `DecryptRequest.Mode`/`.IV`/`.TagSize` exist on the wire (see
[`api.md`](api.md)) but nothing in `cmd/xkmsctl/key.go` sets them. AES-CBC,
AES-CBC-PAD, AES-ECB and a non-default (truncated) GCM tag size are reachable
only through the REST/gRPC/QUIC/MCP APIs directly or the embedded SDK — not
through `xkmsctl`.

```
xkmsctl key encrypt my-secret "hello world" --aad "context-string"
xkmsctl key decrypt my-secret <base64-ciphertext> --nonce <base64-nonce> --tag <base64-tag>
```

## `xkmsctl algorithms`

Symmetric AEAD algorithms appear in the same discovery inventory as every
other algorithm (see [`../post-quantum/cli.md`](../post-quantum/cli.md) for
the equivalent PQC section); they carry no `[post-quantum]` marker.

```
xkmsctl algorithms
```
