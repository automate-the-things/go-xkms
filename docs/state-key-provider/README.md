# OpenTofu state key provider

> **Status: NORMATIVE** · Feature: `state-key-provider` · Repo: `go-xkms` · Last verified: 2026-12-28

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
credentials and token. The caller needs three permissions on `<key-id>`, also
for the first state file: `keys:get`, `keys:encrypt` and `keys:decrypt`.

The encryption method is OpenTofu's own `aes_gcm`; go-xkms supplies only its
key. `--data-key` picks that key's algorithm: `AES-128-GCM`, `AES-192-GCM` or
`AES-256-GCM`. Names are matched exactly, and any other name is refused.
Without the flag the crypto policy decides.

### Algorithm policy

The data key is the use `state-data-key` of the
[crypto-agility contract](../crypto-agility/engineering.md). The operator's
policy bounds every tenant, and the tenant's own policy can only narrow it. The
program asks go-xkms on every run which names both allow this caller:

- without `--data-key` it uses the strongest allowed name: `AES-256-GCM` when no
  policy limits the use;
- a `--data-key` outside the policy is refused, not replaced;
- when the policy allows none of the three names, it is refused.

A stored file whose algorithm is no longer allowed opens only while a policy
retires that name with a `verify_until` date still ahead, and no policy excludes
it otherwise. The next write moves the file to an allowed name. So retire a name
that files still use, rather than only drop it from `allowed`:

```json
{"uses": [{"use": "state-data-key", "allowed": ["AES-256-GCM"],
  "retired": [{"name": "AES-128-GCM", "verify_until": "2027-06-30T00:00:00Z"}]}]}
```

```sh
xkmsctl crypto-policy set --scope tenant --revision 0 --file policy.json
```

To read that date the caller also needs the permission `crypto_policy:get`, in
this case only. The date is judged by the clock of the machine that runs
`xkmsctl`. The program applies the policy to the data key it hands to OpenTofu;
go-xkms does not see that key's algorithm in the wrap call.

### Which keys can wrap

go-xkms must name the algorithm of `<key-id>`, and it must be an authenticated
symmetric cipher such as AES-256-GCM. A key without a named algorithm is
refused, whatever it can do. So the backend decides:

| Backend | Wrapping key |
|---|---|
| software | yes |
| Vault | yes, while go-xkms has the metadata it stored when it made the key; without it the key has no named algorithm |
| Azure Key Vault | yes |
| AWS KMS, GCP KMS, TPM 2.0 | refused: go-xkms names no algorithm for their symmetric keys |
| PKCS#11 | refused: go-xkms does not find its symmetric keys by name |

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

That holds only for a key that authenticates the additional data. So before
each wrap the program reads the key's description (`GetKey`) and refuses a key
whose named algorithm is not an authenticated symmetric cipher. Then it checks
the new wrap before it writes the keys: go-xkms must refuse to decrypt it under
other additional data, and must give the data key back under its own. Only a
failed decryption counts as the refusal; a missing permission, a timeout or any
other error ends the program. REST, QUIC and MCP do not tell a failed decryption
from another internal server error. So over these the program asks for the decrypt
under other additional data once more, after the one that works: a server fault
that has passed by then cannot stand in for the refusal.

The check adds two decrypts to each answer in go-xkms' audit log, and three over
REST, QUIC and MCP; all but one of them show as failed decrypts in the metrics.
OpenTofu can run the program several
times in one command. Each run uses the key:

| Run | Transport | `GetKey` | Encrypts | Decrypts | Uses |
|---|---|---|---|---|---|
| first, without stored metadata | Unix, gRPC | 1 | 1 | 2 | 3 |
| first, without stored metadata | REST, QUIC, MCP | 1 | 1 | 3 | 4 |
| with stored metadata | Unix, gRPC | 1 | 1 | 3 | 4 |
| with stored metadata | REST, QUIC, MCP | 1 | 1 | 4 | 5 |

Every use, a failed decrypt included, counts toward the maximum usage count
of the key's access policy. `GetKey` is not a use and does not count. Only the
encrypt counts toward the key's AEAD usage limits.

An RSA key never gives OpenTofu a data key: its algorithm is not an
authenticated symmetric cipher, so it is refused before anything is encrypted,
also when `crypto.allow_legacy_key_wrap` is set.

## Rotation

`xkmsctl key rotate <key-id>` needs no change to the stack. Stored metadata
names the key version that wrapped it, and go-xkms unwraps under that version.
Every new answer wraps under the current version, so files re-encrypted after
the rotation move to it.

## Refusals

The program fails closed. On any refusal it writes no keys (at most the header),
prints the cause to stderr and exits 1, so OpenTofu gets no key.

The program reads its input first and connects to go-xkms only when it needs the
server. So an input it can refuse by itself is reported as such also when the
server cannot be reached.

These are refused:

- an unknown `--data-key`, or one outside the policy;
- a policy that allows none of the data key algorithms, or that go-xkms does not
  tell, as a server older than the policy does not;
- a stored file whose algorithm the policy excludes, or retired with a date that
  has passed;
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
- a key without a named algorithm, or one whose algorithm is not an
  authenticated symmetric cipher, such as an RSA key;
- a wrap that decrypts under other additional data.

go-xkms authorizes each `GetKey`, wrap and unwrap as the caller, like any other
call.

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
  GitHub into the user cache, or into the test's temporary directory when there
  is none; each run of the test checks it against a pinned
  SHA-256 and fails, not skips, when it cannot be fetched or does not match.
