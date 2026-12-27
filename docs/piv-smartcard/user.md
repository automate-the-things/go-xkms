# PIV Smartcard — User Guide

> **Status: NORMATIVE** · Feature: `piv-smartcard` · Repo: `go-xkms` · Last verified: 2026-12-27

## What PIV gives you

A card — or a TPM, or a token, or a database pretending to be one — with
numbered slots. Each slot has a job. That structure is the whole point: other
tools that read PIV credentials expect the standard slots to hold the standard
things.

| Slot | What belongs there |
|---|---|
| `9a` | authentication — logging in as you |
| `9c` | digital signature — signing documents, non-repudiation |
| `9d` | key management — the slot PIV reserves for decryption keys; the PIV operations are sign, attest, reset and import |
| `9e` | card authentication — used **without** asking you for anything |
| `f9` | the card's own attestation certificate |
| `82`–`95` | retired key-management slots, and the right home for anything else |

**If you just need "a key on the card", use a retired slot.** Taking `9a` for a
general-purpose key breaks authentication for everything else reading the card.

## Prerequisites

- A card and a reader, a TPM, or a PKCS#11 token — whichever your server is
  configured for. The commands are the same in all three cases.
- The card or token PIN. See [`../pin-management/user.md`](../pin-management/user.md).

## See what is there

```
xkmsctl piv list
```

This is the only reliable way to know what a slot holds. Start here.

## Enrolling a credential

The standard sequence — the private key is created in the slot and never leaves
it:

```
xkmsctl piv generate 9a --algorithm ecdsap256 --subject alice
xkmsctl piv csr 9a --subject alice | jq -r .csr > alice.csr
xkmsctl ca sign-csr --csr alice.csr --profile client --output alice.crt
xkmsctl piv store 9a --cert-file alice.crt
xkmsctl piv get 9a
```

The `piv` commands print JSON, so `jq` takes the CSR out of the answer.
`--subject` is the common name only; do not write `CN=` in it.

**`generate` replaces what is in the slot.** If the slot already holds a key, that
key is deleted without a question. Look at `piv list` first.

## Reading and clearing

```
xkmsctl piv get    9a | jq -r .certificate > auth.crt
xkmsctl piv export 9a --format der | jq -r .certificate | base64 -d > auth.der
xkmsctl piv delete 9a
```

`get` and `export` return the **certificate**. There is no command that exports
a PIV private key, deliberately — if there were, the card would be a filing
cabinet rather than a credential.

`delete` removes the certificate. The key stays in the slot until the next
`generate`.

## Where the slots actually live

Your server is configured for one of three backings, and you may not be able to
tell from the client:

- **`file`** — records in the server's database. The slot model is real; the hardware guarantee is
  not. Fine for development.
- **`tpm2`** — TPM non-volatile storage. Real hardware protection, and finite:
  NV space can run out.
- **`pkcs11`** — objects on a token. Real hardware protection, and subject to
  the token's PIN and lockout rules.

If a deployment claims hardware-backed PIV, confirm which one — the commands
look identical and the guarantee does not.

## What `attest_level` means when you log in with a card

Logging in with `POST /api/v1/auth/login/piv` (see
[`../auth-factors/user.md`](../auth-factors/user.md)) mints a token carrying
an `attest_level` claim, so anything that reads the token can tell how much
the login actually proved:

| `attest_level` | What it means |
|---|---|
| `hardware` | The server has attestation anchors (`attestation_roots`) and the attestation you presented with this login proved the key. Or it has no anchors, and it recorded this key as hardware-backed when it was enrolled (a PIV slot on a TPM or a PKCS#11 token). |
| `software` | The server recorded this key as software-backed when it was enrolled, and it is configured to accept that (`allow_unattested`). Not a failure — some deployments knowingly issue software PIV credentials — but it is not a hardware guarantee, and a consumer that refuses non-hardware logins refuses this one too. |
| `unattested` | Nothing proved either way. No enrollment record was found for this key, or the record makes no claim, and the server has no attestation anchors. The server had to be configured to accept this (`allow_unattested`), or the login would have been refused outright. |

On a server with attestation anchors, present the attestation on **every** login.
A recorded `hardware` does not replace it. A key the server recorded as
`software` or `unattested` is refused there, whatever attestation you present.

On a server without anchors the recorded level decides. `hardware` is accepted;
`software` and `unattested` need `allow_unattested`. A server configured with both
`attestation_roots` and `allow_unattested` does not start.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| "invalid slot" | not one of the defined PIV slots | use `9a`, `9c`, `9d`, `9e`, `f9`, or `82`–`95` |
| an internal error on `get` or `export` | often the slot holds no certificate | `xkmsctl piv list` shows what is occupied; the server log has the reason |
| the old key is gone after `generate` | `generate` replaces the key in the slot | enroll the new key; next time check `piv list` and pick an empty retired slot |
| PIN required | the card or token is locked | see the PIN guide — and check lockout before retrying |
| device unavailable | no reader, no card, or the server cannot see the token | server-side hardware |
| NV space exhausted | the TPM has no room for another certificate | free a slot, or reconsider the NV base index |
| other PIV tools stopped recognising the card | something took a standard slot | move it to a retired slot |
| the attestation certificate in `f9` "proves" nothing | it was never chain-verified | verify it against the manufacturer chain |
| attestation fails on a slot that clearly holds a certificate | the key was **imported**, and an imported key cannot be attested | expected — generate the key in the slot if you need attestation |
| an attestation does not prove the key is unique to this card | this backend does not record how the key arrived | only the software (PKCS#8) backend records provenance today; a hardware backend's attestation still proves residency, not exclusivity |

## Where to go next

- PINs and lockouts: [`../pin-management/user.md`](../pin-management/user.md)
- Getting the CSR signed: [`../certificate-authority/user.md`](../certificate-authority/user.md)
- Using the card to log in: [`../auth-factors/user.md`](../auth-factors/user.md)
- The desktop companion's PIV surface: [`go-xkey/docs/`](https://github.com/automate-the-things/go-xkey/blob/main/docs/README.md)
