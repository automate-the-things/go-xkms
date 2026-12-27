# FROST Threshold Signing — User Guide

> **Status: NORMATIVE** · Feature: `frost-threshold-signing` · Repo: `go-xkms` · Last verified: 2026-12-27

## What this is for

FROST lets M of N people or systems jointly sign something without any one
of them ever holding the whole private key — not at setup, and not at
signing time. Use it when a single signing key would be too sensitive to
trust to one machine or one operator: a code-signing root, a treasury key,
a CA intermediate.

**This guide covers the local, operator-run tool.** Everything in it runs
on your own machine and stores key material under a local `--key-dir`. It
does not talk to a remote `xkms` server. The network API (REST, gRPC, MCP)
answers only when `xkmsd` has `backends.frost.enabled` set — see
[`architecture.md`](architecture.md).

**On a server, FROST keys belong to your tenant.** Keys you generate or
import over the network API are stored in your tenant, and every call that
names a key looks for it only there. Other tenants cannot list, read, delete
or sign with your key shares, and you cannot see theirs: naming another
tenant's key gets the same "not found" as naming a key that does not exist.
Two tenants may each use the same key ID.

## Prerequisites

A build with FROST support:

```bash
go build -tags frost ./cmd/xkmsctl
```

(`make build` includes it unless you set `WITH_FROST=0`.)

## Setting up a 2-of-3 group

One person (the "dealer") generates the key packages, and each package is
encrypted so that only its own participant can import it. This tool does not
distribute packages for you: you move the files yourself.

**1. Each participant creates a recipient key** on their own machine,
choosing a FROST passphrase that protects their keys there:

```bash
xkmsctl frost recipient --public-key-file alice.pem \
  --passphrase-file ~/.config/xkms/frost.passphrase
```

The first command run against a `--key-dir` sets its passphrase; `import`,
`round1` and `round2` need the same one later. Supply it with
`--passphrase-stdin`, `--passphrase-file` or the `XKMS_FROST_PASSPHRASE`
environment variable — never on the command line. The examples below assume
it is exported:

```bash
read -rs XKMS_FROST_PASSPHRASE && export XKMS_FROST_PASSPHRASE
```

Send `alice.pem` to the dealer. It is a public key, so the file is not
secret, but its integrity matters: read the printed `recipient_id` to the
dealer over a different channel, such as a call, so a key swapped in transit
is caught.

**2. The dealer generates the packages**, naming each participant's
recipient key:

```bash
xkmsctl frost keygen \
  --key-id treasury-key \
  --algorithm FROST-Ed25519-SHA512 \
  --threshold 2 --total 3 \
  --participants alice,bob,charlie \
  --export-dir ./treasury-packages \
  --recipient 1=alice.pem --recipient 2=bob.pem --recipient 3=charlie.pem
```

This writes three files: `alice_participant_1.json`,
`bob_participant_2.json`, `charlie_participant_3.json`. Each is encrypted to
one participant's recipient key: the files can travel over any channel, and
neither the dealer nor anyone else can read the share back out of them.

**3. Each participant imports their own file** into the `--key-dir` that
holds their recipient key:

```bash
xkmsctl frost import --package ./treasury-packages/alice_participant_1.json
```

Another participant's file is refused ("encrypted to a different recipient
key").

The dealer's own copy of the packages should be deleted once every
participant has imported theirs — the dealer briefly held the whole key
during generation (trusted-dealer mode, by design; a future distributed
key-generation mode would avoid even that moment, but none ships today).

## Signing (2 of the 3 participate)

Signing is two rounds. Every participant who is signing runs round 1
independently:

```bash
# alice
xkmsctl frost round1 --key-id treasury-key --output r1-alice.json
# bob
xkmsctl frost round1 --key-id treasury-key --output r1-bob.json
```

Each produces two files: `r1-alice.json` (the public commitment — share
this) and `r1-alice.json.nonces` (secret — never share this, never reuse it
for a different message).

Collect every signer's commitment file, then each signer runs round 2 with
the **same** commitment set and message:

```bash
# alice
xkmsctl frost round2 --key-id treasury-key -m "release v1.2.3" \
  --nonces r1-alice.json --commitments r1-alice.json,r1-bob.json \
  --output share-alice.json
# bob
xkmsctl frost round2 --key-id treasury-key -m "release v1.2.3" \
  --nonces r1-bob.json --commitments r1-alice.json,r1-bob.json \
  --output share-bob.json
```

Any participant whose key directory holds the key, signer or not, aggregates
the shares into the final signature and verifies it:

```bash
xkmsctl frost aggregate --key-id treasury-key -m "release v1.2.3" \
  --commitments r1-alice.json,r1-bob.json \
  --shares share-alice.json,share-bob.json \
  --output signature.bin

xkmsctl frost verify --key-id treasury-key -m "release v1.2.3" --signature signature.bin
```

## Signing a file instead of a short string

`--message-file` hashes the file with SHA-256 before signing — you are
signing the digest, not the raw bytes:

```bash
xkmsctl frost round2 --key-id treasury-key --message-file release.tar.gz \
  --nonces r1-alice.json --commitments r1-alice.json,r1-bob.json \
  --output share-alice.json
```

Every participant in the same signing session must use `--message-file` on
the same bytes (or `--message-hex` on the same digest) — a mismatch produces
a share that will not aggregate into a valid signature.

## Managing keys

```bash
xkmsctl frost list                                  # table of keys under --key-dir
xkmsctl frost list --format json
xkmsctl frost info treasury-key --show-public-key    # group public key, this participant's ID
xkmsctl frost delete treasury-key                    # prompts unless --force
```

## How your secret share is protected at rest

`xkmsctl frost keygen`/`import` never write a participant's secret share to
disk in the clear, and nothing on disk unlocks it without your FROST
passphrase:

- A dealer package on its way to you is encrypted to your recipient key
  (JWE, ECDH-ES with AES-256 key wrap and AES-256-GCM). The recipient key is
  kept under `--key-dir/frost/secrets` as encrypted PKCS#8 under your
  passphrase, and only its public half ever leaves your machine.

- Each share is sealed (AES-256-GCM, with a key derived via HKDF from a
  dedicated Ed25519 wrapping key) and stored with the key's public parts
  under `--key-dir/frost/public`.
- The wrapping key is stored under `--key-dir/frost/secrets` as encrypted
  PKCS#8, protected by your passphrase. xkmsctl refuses to write it
  unencrypted.
- Both directories are created readable by you only (`0700`).

Someone who copies your `--key-dir` still needs the passphrase to recover a
share, so choose a strong one and keep it off the command line. A wrong
passphrase is refused ("FROST passphrase rejected") and nothing is changed.
Forgetting it makes the stored shares unrecoverable; re-import your key
package under a new `--key-dir` if you still have it.

`xkmsctl` cannot keep the wrapping key in a TPM or HSM: it has no local
hardware backend, and `--backend` values other than `software` are refused
for `xkmsctl frost`. To hold shares behind hardware, run them through
`xkmsd` with `backends.frost.secret_backend` set to `tpm2`, `pkcs11` or a
cloud KMS, where the share is protected by TPM sealing or HSM/KMS envelope
encryption instead.

If you are embedding go-xkms directly in a Go program instead of using
`xkmsctl` — `xkms.AutoInitialize` with `BackendConfigs[xkms.BackendFROST]`,
rather than the CLI's own `openFrostShareBackend`
(`cmd/xkmsctl/frost.go:1399`), which xkmsctl uses instead and is unaffected
— the same fail-closed rule applies one level lower: its internal `pkcs8`
secret store refuses to persist the wrapping key at all unless you set
`"allow_plaintext_keys": true` in that backend's config
(`pkg/xkms/register_frost.go:56`), and you accept that this in-memory,
per-process store has no other encryption-at-rest layer underneath it (see
[`engineering.md`](engineering.md)'s "Daemon backend registration" section).
There is no way to make it silently store the wrapping key in the clear —
go-xkms#1237.

## Things that will surprise you

- **Never reuse a `round1` nonce file.** FROST nonce reuse is catastrophic —
  it can recover the private key. Run `round1` fresh for every signing
  attempt, including retries after a failed `round2`. `round2` records each
  nonce it signs with and refuses one it has seen before, even when two
  signing attempts race.
- **A `--key-dir` written before the switch to go-qrdb entities is not
  read.** Keys stored by an older xkmsctl are not found. Re-import your key
  package into a fresh `--key-dir`, then delete the old directory.
- **Upgrading from a build before #1324.** A `--key-dir` written by an older
  xkmsctl holds a plaintext wrapping key, which every share verb now rejects
  as "FROST passphrase rejected". Re-import your key package into a fresh
  `--key-dir` with a passphrase, then delete the old directory.
- **Packages exported before #1337 cannot be imported.** They carry the
  share in plaintext, and `import` refuses them ("key package is not
  encrypted to a recipient key"). Run `frost recipient`, and have the dealer
  generate a new key with `--recipient` for everyone. Delete the old
  plaintext files.
- **`--key-dir` is per-identity, not per-group.** It holds one
  recipient key, so it can import only the packages encrypted to that key.
  Give each participant a `--key-dir` of its own, or run each one on a
  different machine as intended. Dealer-mode `keygen` writes only to
  `--export-dir`.
- **`xkmsctl frost` never talks to a server.** `--server` / `--transport`
  are ignored. To keep shares on a server, enable `backends.frost` in
  `xkmsd` and use the network API — see
  [`engineering.md`](engineering.md) §"xkmsd configuration".
- **There is no single-signer shortcut.** Key generation refuses a
  threshold below 2, so every key needs the round workflow above; a drop-in
  `crypto.Signer` is not available for these keys.
- **A failed aggregation does not name the culprit.** If `aggregate` fails,
  re-run both rounds with fresh `round1` files; the error does not say which
  participant sent a bad share.

## Operating a FROST group securely

Follow this when you put a FROST key into production. Each step says what
to do and why.

**1. Choose M and N.** Any M of the N participants can sign, and fewer than
M cannot. `--threshold` must be at least 2 and `--total` at most 255.
Choose N above M so that signing still works when some participants are
unavailable: 3-of-5 survives two absent participants.

**2. Decide where shares live.**

- On operator machines with `xkmsctl`, each share is protected by that
  participant's FROST passphrase. Choose a strong passphrase per
  participant and supply it from a file or stdin, never on the command line.
- On a server, set `backends.frost.secret_backend` to `tpm2`, `pkcs11` or a
  cloud KMS (`awskms`, `gcpkms`, `azurekv`, `vault`) so the share is sealed
  by hardware or a managed key rather than by software.

**3. Run the dealer ceremony.**

1. Every participant runs `frost recipient` on their own machine and sends
   the public key file to the dealer.
2. Every participant reads their `recipient_id` to the dealer over a
   second channel; the dealer compares it before using the file.
3. The dealer runs `frost keygen` with one `--recipient` per participant,
   on a machine with no other duties.
4. Participants move their own package and run `frost import`.
5. The dealer deletes the export directory once every import has succeeded.
   The dealer saw every share during generation; nothing should outlive the
   ceremony on that machine.

**4. Prove the group works.** Before relying on the key, have exactly M
participants sign a test message and run `frost verify` on the result.

**5. Sign safely, every time.**

- Run `round1` fresh for every signing attempt, including retries. Delete
  each `.nonces` file once its `round2` has run.
- Every signer uses the same message input and the same commitment set.
- Move commitment and share files between participants over an
  authenticated channel, so nobody can substitute another participant's
  commitment.

**6. Back up, separately.** Back up each participant's `--key-dir` on its
own, encrypted, and never in the same place as another participant's. A
backup of M participants' directories in one place is a copy of the key.

**7. Respond to incidents.**

- *A share or passphrase may be exposed, and fewer than M are affected.*
  The key is still safe. Generate a new key, have every participant import
  their new package, move signing to it, and delete the old key with
  `frost delete` on every machine.
- *M or more shares may be exposed.* Treat the key as compromised: stop
  using it, withdraw trust in its public key wherever it is relied on, and
  generate a new one.
- *A nonce file was used twice, or `round2` reports a nonce already used.*
  The second use was refused if nonce tracking saw both; investigate how the
  file was reused. If the same nonces may have signed two different
  messages anywhere, treat that participant's share as exposed.
