# PKCS#11 Backend — User Guide

> **Status: NORMATIVE** · Feature: `pkcs11-backend` · Repo: `go-xkms` · Last verified: 2026-10-12

## What this is for

Use the PKCS#11 backend when your signing/encryption keys must live inside
a hardware security module or smart card — a SoftHSM2 token for
development, a YubiKey for PIV-style deployment, or a production HSM
(nCipher/nShield, CloudHSM, etc.) — instead of on disk. Once configured,
every `xkmsctl`/SDK/REST/gRPC/MCP key operation works against it exactly
like the `software` backend; the difference is where the private key
actually lives, and that it never leaves the device.

## 1. Build with the tag

```bash
go build -tags pkcs11 ./cmd/xkmsd
```

cgo is required. Without the tag, an `xkmsd` whose configuration enables
`pkcs11` (or sets `rng.mode` or `rng.fallback_mode` to `pkcs11`) refuses to
start before it asks for a backend PIN: the error ends with
`server: backend not compiled in: PKCS#11 (use -tags pkcs11)`, and `xkmsd`
exits non-zero.

## 2. Prepare the token (you do this once, with vendor tooling)

`xkmsd` never initializes a token itself. For SoftHSM2 (what CI uses):

```bash
softhsm2-util --init-token --slot 0 --label 'xkms' --so-pin 12345678 --pin 87654321
softhsm2-util --show-slots
```

For any device, the generic Cryptoki tool works too:

```bash
pkcs11-tool --module /path/to/vendor.so --list-slots
```

## 3. Point `xkmsd` at it

```yaml
backends:
  pkcs11:
    enabled: true
    library: "/usr/lib/softhsm/libsofthsm2.so"
    token: "xkms"
    pin: "credential://pkcs11-user-pin"
```

The PIN must be a reference to a credential held in xkms. A literal PIN or an
empty value is refused and `xkmsd` does not start; see
[`engineering.md`](engineering.md) §"PIN resolution".

Known library paths:

| Device | Library |
|---|---|
| SoftHSM2 | `/usr/lib/softhsm/libsofthsm2.so` |
| YubiKey PIV | `libykcs11.so` (`/usr/lib/x86_64-linux-gnu/libykcs11.so`) |
| nCipher / nShield | `/opt/nfast/toolkits/pkcs11/libcknfast.so` |
| Nitrokey HSM / SmartCard-HSM | `/usr/lib/opensc-pkcs11.so` |

Prefer `token:` (a label) over a slot number — slot numbers are not stable
across reboots or re-enumeration, and on a multi-token host the wrong slot
means the PIN gets presented to the wrong token, burning a retry attempt.

Prefer a token whose PIN policy tolerates being supplied
once at daemon boot, rotating it through vendor tooling rather than through
xkms.

## 4. Generate and use a key

```bash
xkmsctl --backend pkcs11 key generate demo-key \
  --key-type signing --key-algorithm ecdsa --curve P-256
xkmsctl --backend pkcs11 key sign demo-key "$(base64 -w0 payload.bin)"
```

`key sign` signs the bytes of its `<data>` argument as given: here, the base64
text of `payload.bin`.

Confirm on the device side that the private half is genuinely not readable:

```bash
pkcs11-tool --module /path/to/vendor.so --login --pin <PIN> --list-objects --type privkey
```

## Things that will surprise you

- **Ed25519 doesn't work on every token.** It needs PKCS#11 v3.0 Edwards
  support (SoftHSM2 ≥ 2.6) and is rejected outright on YubiKey PIV — use
  `ecdsa-p256` or `rsa` there.
- **Tampered sealed data is only identified as tampering on a token that
  says so.** A token that refuses an AES-GCM ciphertext with
  `CKR_ENCRYPTED_DATA_INVALID` (SoftHSM 2.7.0 and later, most HSMs) is
  reported as a sealed-data authentication failure; SoftHSM 2.6.x answers
  `CKR_GENERAL_ERROR`, which is also what a failing token returns, so there
  the unseal fails with that code and is not classified. Use SoftHSM 2.7.0
  or later — `scripts/build-softhsm.sh` builds the pinned release, and every
  image in this repository already ships it.
- **A generated key is never exportable.** Keys this backend generates are
  created `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, so they cannot be
  wrapped out. Only an imported key requested as `exportable` can be. See
  [`engineering.md`](engineering.md#security-cka_sensitive-vs-cka_extractable).
- **Import and export depend on the token.** The backend asks the token at
  login what it can do. A token that cannot take a wrapped key in, or cannot
  wrap one out, reports `Import` or `Export` as `false` in its capabilities and
  refuses the call. OP-TEE's token takes in RSA keys and secret keys and does
  not export. It cannot take in an EC key, so the backend refuses that import;
  generate the EC key in the token instead. The wrapped key you send has the
  same form for every token.
- **An RSA key signs and decrypts; it does not wrap other keys.** Keys are
  made for one of the two, because some tokens refuse a key that does both.
  A key made by an earlier release goes on working.
- **Confirming it came up.** xkmsd logs `PKCS#11 backend initialized` with
  the library and token after a successful login
  (`pkg/server/backend_pkcs11.go:56`); without that line the backend is not
  serving.
- **Multi-token hosts need `token:` set explicitly.** Every backend
  operation resolves the slot by label for exactly this reason — grabbing
  "the first slot" would authenticate your PIN against somebody else's
  token and burn their retry counter.
- **A key can't be replaced in place, but it can be rotated.** The provider's
  `RotateKey`, which would put a new key under the old name, returns
  `backend.ErrOperationNotSupported`, and `Capabilities().KeyRotation` is
  `false`. Processes can share a token and PKCS#11 has no lock between them, so
  such a rotation in one could destroy the key another has just put into
  service. CLI and REST users don't need it: `xkmsctl key rotate <key-id>` and
  `POST /api/v1/keys/{id}/rotate?backend=<name>` go through the service, which
  generates a new key on the token under a version name of its own (`<key-id>--v2`,
  then `--v3`) and makes it current. The old version keeps its key and stays
  enabled, so its signatures still verify and its ciphertext still decrypts
  until you disable or retire it with `xkmsctl key version`. ML-DSA keys are
  the exception: the service refuses to rotate them.
- **An ML-DSA key needs a public key the token gives out.** The backend checks
  every ML-DSA signature against the public key of the signer before it returns
  it, and refuses with `backend.ErrKeyNotFound` when the token signed with
  another key. A token that lists the ML-DSA mechanisms but gives no `CKA_VALUE`
  for the public key therefore has no ML-DSA in `Capabilities()`.
- **Attestation needs a device attestation key the token may not have.**
  `key attest` (or the SDK's `AttestKey`) works only if the token publishes
  a certificate + signing key under the fixed
  `DeviceAttestationKeyLabel` — SoftHSM has none by default. See
  [`architecture.md`](architecture.md) §"Attestation."

## Common failure modes

| Symptom | Cause | Fix |
|---|---|---|
| `pkcs11: library not found` | `Config.Validate()` could not stat `library` | Fix the path; check `ldd` for missing vendor dependencies. |
| `failed to load PKCS#11 library: <path>` | `C_GetFunctionList` unavailable / not a Cryptoki module | Wrong `.so`; check architecture and `LD_LIBRARY_PATH`. |
| `pkcs11: token not found: token label "x" not found` | Label mismatch (labels are space-padded to 32 bytes) | `--show-slots`/`--list-slots` and copy the label exactly. |
| `pkcs11: token not initialized` on every call | `Login()` never called, or it failed | Check startup logs; the token must already be SO-initialized. |
| `failed to create session pool: ... login failed` | Wrong user PIN (`CKR_PIN_INCORRECT`) or locked token | Verify the PIN; check the device's retry counter before retrying. |
| `CKR_USER_ALREADY_LOGGED_IN` | Another pool/manager already logged in on the token | Benign; tolerated by the pool and import/export paths. |
| `CKR_OPERATION_ACTIVE` | A search or crypto operation left open on a session | A session handle escaped its `WithSession` callback — file a bug. |
| `pkcs11: invalid pin length` / `invalid SO pin length` | PIN shorter than 4 characters | Supply a real PIN. |
| `pkcs11: SO PIN required ... (provide management key)` | YubiKey PIV key generation without `so-pin` | Set the management key as `SOPIN` (library embedding only — no daemon YAML field). |
| `CKR_ATTRIBUTE_VALUE_INVALID` on YubiKey keygen | Full attribute template sent to `libykcs11` | Ensure the library path is detected as PIV (`IsYubiKeyPIV`). |
| `pkcs11: unsupported key algorithm: ... Ed25519` | Ed25519 requested on PIV | Use ECDSA P-256 or RSA. |
| `backend.ErrKeyNotExportable` | `exportable=false` on the request, or `CKA_EXTRACTABLE=false` on the object | Non-recoverable for that key — see [`architecture.md`](architecture.md). |
| `this token unwraps only RSA private keys and secret keys` | An EC key, or another private key that is not RSA, was to be imported into OP-TEE's token | Generate the key in the token. |
| `operation not supported` on import or export | The token lists no mechanism for it | Generate the key in the token, or use a token that lists `CKM_RSA_AES_KEY_WRAP` with unwrap (import) or `CKM_RSA_PKCS_OAEP` with wrap (export). |
| `failed to unwrap key with RSA-AES key wrap` | The token refused the wrapped key: it is damaged, or the token does not take the algorithm's hash | On SoftHSM2 use `RSA_AES_KEY_WRAP_SHA_1`; it takes no other hash. |
| `failed to unwrap key with RSA-OAEP` / `CKR_ARGUMENTS_BAD` | Token does not support OAEP unwrap for secret keys (SoftHSM2) | Use an `RSA_AES_KEY_WRAP_*` import algorithm (hybrid path). |
| `CKR_KEY_FUNCTION_NOT_PERMITTED` from ECDH derive | Base key lacks `CKA_DERIVE` | See [`engineering.md`](engineering.md) §"Signing, decryption, symmetric, ECDH." |
| ML-DSA refused | `probeQuantumMechanisms` did not see the mechanism, or the token does not report the parameter set | Token lacks PKCS#11 v3.2 PQC support for that set. |
| ML-DSA refused with `token gives no public key` | The token omits `CKA_VALUE` on an ML-DSA public key, so no signature could be checked | Use a token or firmware that gives the encoded public key. |
| ML-KEM refused | This backend creates no ML-KEM keys on any token | Use another backend for ML-KEM. |
