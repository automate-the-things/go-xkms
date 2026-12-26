# OpenTofu state key provider

> **Status: NORMATIVE** · Feature: `state-key-provider` · Repo: `go-xkms` · Last verified: 2026-12-24

SPEC row `state-key-provider`: OpenTofu encrypts and decrypts its state and
plan files with a key that never leaves go-xkms, through OpenTofu's external
key-provider hook.

## Use

`xkmsctl key state-provider <key-id>` is the program OpenTofu's `external` key
provider runs. `<key-id>` is a go-xkms AES-256-GCM key, the key-encryption key:

```sh
xkmsctl key generate tofu-state --backend software --key-type aes \
  --algorithm aes-256-gcm --key-size 256
```

```hcl
terraform {
  encryption {
    key_provider "external" "xkms" {
      command = ["xkmsctl", "key", "state-provider", "tofu-state", "--backend", "software"]
    }
    method "aes_gcm" "xkms" {
      keys = key_provider.external.xkms
    }
    state {
      method = method.aes_gcm.xkms
    }
    plan {
      method = method.aes_gcm.xkms
    }
  }
}
```

xkmsctl reaches go-xkms with its usual configuration: server, TLS
credentials and token.

The encryption method is OpenTofu's own `aes_gcm`; go-xkms supplies only its
key. `--data-key` picks that key's algorithm: `AES-128-GCM`, `AES-192-GCM` or
`AES-256-GCM`. The default is `AES-256-GCM`, per the
[crypto-agility defaults](../crypto-agility/engineering.md). Names are matched
exactly, and any other name is refused.

## Protocol

The program speaks version 1 of OpenTofu's external key-provider protocol:

1. It writes the header `{"magic":"OpenTofu-External-Key-Provider","version":1}`
   on one line.
2. It reads stdin, which is either `null` (OpenTofu has no stored metadata) or
   `{"external_data":{...}}`, the metadata a previous answer gave.
3. It writes `{"keys":{"encryption_key":...,"decryption_key":...},"meta":{"external_data":{...}}}`.
   `decryption_key` is present only when stdin carried metadata.

Each answer makes a fresh random data key. go-xkms encrypts it under
`<key-id>`, and the metadata carries only that wrapped data key:

| Field | Meaning |
|---|---|
| `version` | metadata version, `1` |
| `key_id` | the go-xkms key that wrapped the data key |
| `key_version` | the version of that key that wrapped it, never zero or absent |
| `data_key` | the data key algorithm |
| `ciphertext`, `nonce`, `tag`, `gcm_nonce_mode` | the wrapped data key, as go-xkms returned it |

The wrap's additional authenticated data binds the key id and the data key
algorithm. Metadata that is relabelled, moved to another key or altered fails
to unwrap.

That holds only for a key that authenticates the additional data, so every new
wrap is checked before its keys are written: go-xkms must refuse to decrypt it
under other additional data, and must give the data key back under its own. The
caller therefore needs permission to encrypt and to decrypt with `<key-id>`,
also for the first state file. Only a failed decryption counts as the refusal;
a missing permission, a timeout or any other error ends the program. REST, QUIC
and MCP do not tell a failed decryption from another internal server error; the
second decrypt, which must succeed, rules out only a fault that lasts.

The check adds two decrypts to each answer in go-xkms' audit log; one of them
shows as a failed decrypt in the metrics. OpenTofu can run the program several
times in one command. Each run uses the key:

| Run | Encrypts | Decrypts | Uses |
|---|---|---|---|
| first, without stored metadata | 1 | 2 | 3 |
| with stored metadata | 1 | 3 | 4 |

Every use, the failed decrypt included, counts toward the maximum usage count
of the key's access policy. Only the encrypt counts toward its AEAD usage
limits.

An RSA key never gives OpenTofu a data key: go-xkms refuses its PKCS#1 v1.5
padding unless `crypto.allow_legacy_key_wrap` is set, and with that option the
check refuses it, because its encryption ignores the additional data.

## Rotation

`xkmsctl key rotate <key-id>` needs no change to the stack. Stored metadata
names the key version that wrapped it, and go-xkms unwraps under that version.
Every new answer wraps under the current version, so files re-encrypted after
the rotation move to it.

## Refusals

The program fails closed. On any refusal it writes no keys (at most the header),
prints the cause to stderr and exits 1, so OpenTofu gets no key.
These inputs are refused:

- an unknown `--data-key`;
- stdin that is malformed, has unknown fields or trailing data, or is larger
  than 1 MiB;
- metadata of an unknown version, or one that names another key;
- metadata without a `key_version`, or with version zero, before any call to
  go-xkms: a decrypt that names no version would try every enabled one;
- a data key go-xkms will not unwrap, or one of the wrong length;
- a failed wrap, for example because the key does not exist or the caller may
  not use it;
- a wrap whose answer names no key version, as a server older than key
  versions gives;
- a wrap under a key that does not authenticate the additional data, such as
  an RSA key.

go-xkms authorizes each wrap and unwrap as the caller, like any other encrypt
or decrypt.

### Metadata without a key version

A state file whose metadata has no `key_version` does not open until the
operator writes the version back:

1. Back up the state file.
2. Base64-decode the value of `key_provider.external.xkms` (the provider's name
   in the stack) in the file's `meta` object. It is JSON.
3. Set `key_version` in its `external_data` to the version of the key that
   wrapped the data key: `1` if the key was never rotated. Otherwise try the
   key's versions in turn; a wrong one is refused and leaves the file as it is.
4. Base64-encode the JSON and put it back.

The next write of the state stores a version. A saved plan is made again
instead.

## Seam

The provider repository's deployments configure the `key_provider "external"`
block above in their stacks. This repository ships the program, the
`sdk/go/statekey` protocol and its tests:

- `sdk/go/statekey` (unit);
- `cmd/xkmsctl` (`key state-provider`);
- `test/integration/state-key-provider`, run with
  `make integration-test-state-key-provider`, against a real xkmsd on every
  transport. No CI workflow runs this suite yet, `TestOpenTofu` included: run
  it by hand after a change here. `TestOpenTofu` runs OpenTofu 1.13.11 over
  REST with the `key_provider "external"` block above: `init`, `apply`,
  `xkmsctl key rotate`, `apply` again with the stack unchanged, and a saved
  plan. It checks that the state and plan files are encrypted, that the state
  moves to the new key version, and that a state without its key version opens
  once it is written back. The first run downloads the OpenTofu release from
  GitHub into the user cache; each run of the test checks it against a pinned
  SHA-256 and fails, not skips, when it cannot be fetched or does not match.
