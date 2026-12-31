# Attestation Verifier — User Guide

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-12-27

## What this is for

Requiring that a certificate request prove, cryptographically, that its key
lives in a specific vendor's hardware — a YubiKey, a TPM 2.0 chip, an Android
device's StrongBox — before `xkmsd` signs it. Without this configured,
attestation-gated issuance is off: nothing checks where a CSR's key actually
lives.

Gating certificate requests is an operator-facing, config-only feature: no CLI
verb and no end-user workflow. Appraising a TPM quote against stored
endorsements and reference values has `xkmsctl attestation` verbs; see
[`cli.md`](cli.md).

## Turning it on

Add an `attestation:` block to the xkmsd config, naming, per format, the root
certificates you trust to have issued that vendor's device certificates:

```yaml
attestation:
  formats:
    tpm2:
      external_root_paths:
        - /etc/xkms/tpm-manufacturer-root.pem
    yubikey-piv:
      external_root_paths:
        - /etc/xkms/yubico-piv-root.pem
    android-key-attestation:
      embedded_roots:
        - google-hardware-attestation
```

A DICE device uses the key `dice`, with its vendor's root under
`external_root_paths`.

The `tpm2` and `android-key-attestation` roots are imported into the server's
trust store, and that store decides from then on: a root removed there stays
removed. Android requests also need an enrollment policy that only a program
embedding the service can set; `xkmsd` sets none and refuses them.

Restart `xkmsd`. On startup it logs which formats were wired, in no particular order:

```
Hardware attestation trust anchors wired  formats=[tpm2 yubikey-piv android-key-attestation]
```

A format you did not list here is refused at issuance time, not silently
accepted — a client that submits an attestation chain for a format you never
configured gets an explicit "not configured" error, not a certificate.

A **broken** configuration — a path that does not exist, a PEM that does not
parse, or a `yubikey-piv` or `dice` format left with zero resulting roots — is **fatal at startup**,
not a runtime surprise discovered under load. Fix the config and restart;
there is no partial-service mode where some formats work and others silently
do not. A `tpm2` or `android-key-attestation` format with no root does start:
it logs a warning and refuses every attestation until a root is imported.

## What "attestation-gated" actually checks

Two things, both required:

1. **The evidence traces to a root you configured for that format.** A TPM
   chain has to terminate at the TPM manufacturer root you named; a PIV
   chain at the Yubico root; an Android chain at Google's Hardware
   Attestation root (or your own, if you supplied one instead of the
   embedded default).
2. **The evidence is actually about the key being certified**, not just
   "some hardware, somewhere." A caller cannot present a genuine chain
   captured from a different device or a different key and have it certify
   theirs.

Both matter. The first without the second would let anyone holding *any*
valid attestation chain — these are not secret, they travel with every
enrollment — attach it to a CSR for a key they generated in plain software
and receive a certificate that reads as hardware-backed to every relying
party that checks it.

## The one escape hatch, and why you probably don't want it

A format can, in principle, present evidence this server has no way to check
for key binding — not "the binding failed," but "there is no mechanism here
to check it at all." Refusing those requests is the default. An embedder can
call `AllowUnboundAttestationFormats(true)` to accept them anyway — there is
no config key or CLI flag for this, only a Go API a server binary can call —
and every certificate issued that way is logged at `WARN` stating plainly
that it asserts hardware backing this server did not establish. Turning it on
is a decision to accept that gap for a specific deployment; it does not widen
any other check. Key binding and challenge freshness stay enforced no matter
what.

## Appraising a running Linux system

A firmware event log never records what the running kernel measures. The
kernel's Integrity Measurement Architecture (IMA) keeps its own list: one
entry for each file its policy measures, each extended into TPM register 10. Send that list with a
quote and the Verifier compares each file it proves with the signed file
digests of your reference values.

**Take the quote and the list.** The quote must select registers 0 to 10.
Take the quote first and copy the list after it. Entries the kernel adds after
the quote are counted as unjudged and do no harm; a list that ends before the
quoted value is reported as forged.

**Send the list.**

- CLI: `xkmsctl attestation appraise ... --ima-log <file>`, with any protocol.
  See [`cli.md`](cli.md).
- Go: set `IMALog` in the `AppraiseAttestationQuote` request, with any
  transport or embedded.
- Other clients: the field `ima_log`, base64 in JSON.

REST, QUIC and MCP take a list of about 3 MiB; gRPC and the Unix socket take
almost 4 MiB. The Go clients and `xkmsctl` refuse a larger list before they send
it over REST, QUIC or MCP; over gRPC and the Unix socket the server refuses it.
The error names the size and the limit. The exact limits and
errors are in [`api.md`](api.md) §"The IMA list".

**Read the result.** The appraisal is verified only when the `ima-log` check
passes with the others. That check needs all of the following:

- a verified quote that selects register 10, and a list that replays to it;
- a first entry, `boot_aggregate`, that matches the quoted registers 0 to 9;
- at least one file entry after it;
- every proven file in the signed reference values with the same digest, or in
  a folder they excuse;
- every proven measured buffer, such as the kernel's command line at a kexec,
  in the signed reference values by its recorded name and with the same digest;
  no folder excuses one;
- no violation (a file the kernel could not measure) and no entry of another
  register before the quoted value.

**"Unanchored"** means no verified quote proves the list, so it is only what
the sender says. This happens when the quote does not verify, does not select
register 10, uses a bank whose hash the Verifier does not support, or holds
register 10 at its reset value. The files are still compared and the
differences reported, but the claims have the class `declared` in place of
`measured`, the `ima-log` check is `absent`, and the result is not verified.
Do not act on an unanchored list as if it were proof.

**What the kernel's IMA policy must cover.** The kernel records only what its
policy tells it to. A file the policy does not measure leaves no entry, and
the Verifier cannot report it: a list that passes says that the recorded files
are the signed ones, not that nothing else ran. So the policy must:

- measure every kind of file you want judged;
- use the templates `ima-ng`, `ima-sig`, `ima-modsig` and `ima-buf` only; a
  list with an entry of another template does not pass, and the result names
  the template;
- hash files with an algorithm your reference values state a digest in, one of
  SHA-256, SHA-384 or SHA-512;
- record `boot_aggregate` in the bank you quote; in another bank it cannot be
  compared;
- extend register 10, not another register.

It must also not measure files or buffers you have no signed digest for, such
as logs or caches: each one is unknown and fails the check. Either keep them
out of the policy, or, for files, have the signed reference values excuse their
folder. An
excused folder is a path that ends in `/`, and never `/` itself.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| server fails to start after adding `attestation:` | a bad path, unparseable PEM, or a format with zero roots | check the exact path/PEM named in the startup error; `AttestationConfig.Verifiers()` refuses to build an anchorless verifier |
| a CSR with an attestation chain is refused, "not configured" | the format on the request has no matching entry under `attestation.formats` | add it, or confirm the client sent the format string you expect (matching is case-insensitive) |
| a genuine device's CSR is refused, chain does not anchor | the configured root does not match the device's actual issuer, or the wrong root was pasted in | re-check the vendor root against the device's own chain |
| a genuine device's CSR is refused, "key not bound" | the attestation chain does not attest to the key in this specific CSR | the client attached the wrong chain, or an old one; regenerate the attestation for this key |
| a genuine device's CSR is refused, "challenge does not match" | the evidence carries a different (or no) challenge than the one this server expects | for formats with a challenge mechanism, confirm the client used the nonce the server actually issued |
| TCG-CSR-IDEVID enrollment fails at the same kind of check | the TCG carrier calls this same gate for the TPM2 format — same causes, different route (`SignTCGCSR`, not `SignCSR`) | see [`../certificate-authority/user.md`](../certificate-authority/user.md) for the TCG enrollment ceremony itself |
| an appraisal with an IMA list says "unanchored" | no verified quote proves the list | quote registers 0 to 10 in a SHA-256, SHA-384 or SHA-512 bank, and check the quote's own check |
| "attestation evidence is over the ... limit" | the request is larger than REST, QUIC or MCP carries | use gRPC or the Unix socket for a list between 3 and 4 MiB; see [`api.md`](api.md) §"The IMA list" |
| `ResourceExhausted` over gRPC or the Unix socket | the request is over the server's message limit, or a rate limiter refused it; the status is the same for both, and the client adds "the attestation request is ... bytes" to either when the request is over 4 MiB | read the server's reason at the start of the error text: if it names a message size, send a smaller request or have the limit raised, see [`api.md`](api.md) §"The IMA list"; if it names a rate limit, wait and send the same request again |
| `ErrAttestationIMALogIgnored` | the server did not judge the list, for example because it is older than the field | upgrade xkmsd; do not use the verdict |

## Where to go next

- Appraising a quote, with or without an IMA list: [`cli.md`](cli.md)
- Reporting a device's boot stage by stage with a signed stage table:
  [`stage-table.md`](stage-table.md)
- The CSR route this gates, and its error responses on the wire:
  [`../certificate-authority/api.md`](../certificate-authority/api.md)
- Generating an attestation to submit in the first place:
  [`../key-management/cli.md`](../key-management/cli.md) (`xkmsctl key
  attest`), [`../tpm2/user.md`](../tpm2/user.md),
  [`../pkcs11-backend/user.md`](../pkcs11-backend/user.md)
- TPM manufacturer/EK trust for the TCG-CSR-IDEVID enrollment ceremony
  specifically (a separate anchor set from this feature's):
  [`../certificate-authority/engineering.md`](../certificate-authority/engineering.md)
- Verifying that a *live TLS peer* is currently attested, a different
  question from CSR issuance: [`../attested-peer/user.md`](../attested-peer/user.md)
