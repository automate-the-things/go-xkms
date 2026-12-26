# Attestation Verifier — Writing a stage table

> **Status: NORMATIVE** · Feature: `attestation-verifier` · Module: `go-xkms` · Last verified: 2026-11-12

A stage table lets the Verifier report a device's boot one stage at a time
instead of as one verdict for the whole event log. It is a signed reference
document (a CoRIM) like any other: you store it with
`xkmsctl attestation reference-values put` and name it in
`xkmsctl attestation appraise --reference-values`. No board's stage names
live in go-xkms; they live in the table you sign.

## What an entry is

Each entry is a CoMID reference value whose environment class carries an
`index`. The class fields mean:

| Field | Meaning |
|---|---|
| `model` | The stage's name, as the claim reports it (`trusted-firmware`, `kernel`, ...). |
| `layer` | `0` puts the stage in the firmware layer; any other value, or none, in the boot layer. |
| `index` | The event's position among the events extended into its register, counting from 0. `EV_NO_ACTION` events are not counted. |

The entry's measurement says where the event is and what it must be:

- **A measured stage** has one measurement keyed by a uint: the PCR the
  event extends. It carries the event's digest in every bank a device may
  quote (SHA-256, SHA-384, ...), exactly one digest per bank.
- **A stage only the hardware root vouches for** (a boot ROM, say) has a
  measurement with no key. Its digest is optional. The Verifier never
  reports such a stage as measured. Its claim is `endorsed` only with a
  verified hardware report that binds that stage to the device, and no
  check of this release verifies one: a passing EK or attestation-key
  chain certifies the TPM, not what its boot ROM ran. Such a stage is
  therefore `absent`, and its layer does not affirm.

Upload refuses an entry the Verifier cannot place: a measurement keyed by
anything but a register or nothing (a file path, an OID or a UUID, say), an
entry with no stage name (`model`) or one longer than 128 bytes, an entry
that does not carry exactly one measurement (a stage is one event or one
stage the hardware root vouches for, never both), a position no event log
can hold (at or past 65536), two entries naming the same register and
position, in one layer or two, a stage name one layer gives both an entry
with a register and one without, and a table of more than 1024 entries.

The table must also carry the final PCR values, as every reference document
does, in at least one bank that holds both the entries' digests and the
final value of every register they name; upload refuses a table no bank can
appraise. The final values are compared whether or not the stages could be
judged, so a table can only add reasons to refuse a quote, and a final
value the quote proves wrong refuses it even without an event log, or when
the quote lacks another register the table names. A document without stage
entries is judged as before: a quote that lacks a register it names is
`absent`.

## How the Verifier reads it

1. The quote and the event-log replay must pass first. A table that names
   stages cannot be judged without an event log.
2. Each named stage is found by its register and position, **never by the
   text the event carries**: the replay proves an event's digest, register
   and order, not its text.
3. An event whose digest differs from the signed one, or a named event the
   log lacks, refuses the quote (`baseline: forged`) and is named by its
   stage. So does an EFI variable event on a replayed register whose data
   is not one `UEFI_VARIABLE_DATA` structure, or whose recorded digest is
   not the digest of that data (for `BootOrder` and `Boot####` in PCR 1,
   the digest of the variable's value alone is accepted too), named by its
   register and position: it makes no claim.
4. When the events and the final values match, every event of every replayed register makes
   one claim, in `firmware_stages` or `boot_stages`:
   - `measured`: an event the table names;
   - `unlisted`: an event no entry names, reported by register and
     position only, in the layer of the named event before it on its
     register. Its layer's result does not affirm (its executables warn).
     A quoted register the replay left out only because the submitted
     launch log calls it a launch register (the Verifier is not configured
     with it) is `unlisted` by register alone, in the firmware layer,
     whether or not the boot log records events for it.
     Past 256 unlisted events, the unlisted events of each register and
     layer make one claim by register alone, so the result stays small
     enough for every transport to return.
     An unlisted event is a different answer from an altered one: the
     altered one refuses the quote.
   - `endorsed` or `absent`: a stage with no register, as above.

   A claim that is neither `measured` nor `endorsed` leaves the baseline
   `absent` (the result is not verified, with no cryptographic failure),
   naming each such stage or event; the claims are still returned. A caller
   that admits on `verified` alone never admits a boot whose stages do not
   affirm.
5. The signed results gain a `firmware` result, between `hardware` and
   `boot`, only when there are firmware stage claims. Each lists its stages
   under `basis.stages`. The firmware result rests on the quote, the event
   log and the baseline; a container launch log's check stays in the boot
   result. The stage lists reach the CLI over every transport. An appraisal against a document without stages
   gets the same two results as before.

`xkmsctl attestation appraise` prints one line per stage, for example:

```
Firmware stage boot-rom: absent
Firmware stage trusted-firmware: measured at PCR 0 event 1 (sha256 0202...)
Firmware event at PCR 0 event 2: unlisted (sha256 0e0e...)
Boot stage kernel: measured at PCR 4 event 0 (sha256 0404...)
```

An unlisted claim made by register alone prints as
`Firmware events at PCR 4: unlisted`.

## List every event

Every event on every register the quote covers and the log replays is a
stage or is unlisted, separators included. Write an entry for each event
your firmware extends, or expect the layer to warn and the quote not to
verify.

## PC and UEFI platforms need no table

A log with a separator in a firmware register (PCR 0 to 7), or with a unified
kernel image's section names in PCR 11, also makes named claims by itself, in
`uefi_firmware` and `uefi_boot`:

| Claim | Layer | From |
|---|---|---|
| `first-measurement`, `firmware` | firmware | PCR 0 |
| `option-rom` | firmware | PCR 2 |
| `secure-boot`, `secure-boot-pk`, `secure-boot-kek`, `secure-boot-db`, `secure-boot-dbx`, `secure-boot-configuration`, `secure-boot-authority` | firmware | PCR 7 |
| `unified-kernel-image` | boot | PCR 4 |
| `uki.<section>` (such as `uki.linux`), `pcr-policy-signer` | boot | PCR 11 |
| `kernel`, `initrd` | boot | PCR 9 |
| `command-line` | boot | PCR 9 and 12 |

- Each claim names its register, position and digest. An event is placed by
  its register, its position around the register's separator, and data that
  hashes to its digest, never by its event type: the quote does not vouch for
  the type.
- A claim carries `contents` (the Secure Boot variable, a key list, the
  command line, the policy key) only when they hash to the proven digest in
  every bank the log carries.
- A variable event that does not parse, data its digest does not bind, and an
  event type that disagrees with the event's place each make the baseline
  `forged`, naming the register and position. Such a log makes no claim.
- An event these facts do not place is `unclassified`, by register and
  position. Its layer's signed result warns. It does not change `verified`: a
  caller that admits on `verified` alone must read the signed results too, or
  use a stage table. A boot with several images in PCR 4 (shim and GRUB, or a
  separate boot manager) has such events.
- A quoted register that only the submitted launch log takes out of the
  replay is `unclassified` by register alone, in the layer the register's
  events have: firmware for PCR 0, 2 and 7, boot for any other. This also
  holds when no replayed register marks the log as a PC's and a hidden one
  could have (PCR 0 to 7, or 11).
- `secure-boot`, `secure-boot-pk`, `secure-boot-kek`, `secure-boot-db` and
  `secure-boot-dbx` have one value each. A variable measured twice before the
  separator of PCR 7 is not claimed, and none of the five is while an event
  there neither parses as a variable nor hashes to its digest: these events
  are `unclassified`.
- `secure-boot-authority` is a variable measured in PCR 7 after the
  register's separator: `db`, or any variable other than `SecureBoot`, `PK`,
  `KEK` and `dbx`, which are `unclassified` there. The claim alone does not
  show that the variable verified an image.
- The other registers make no claim here; the final register values and the
  stage table cover them.
- Past 1024 claims or 512 KiB of contents, the remaining events are
  `unclassified`.

The signed results list these claims under `basis.uefi`. Firmware claims make
the signed `firmware` result with no stage table.

## When not to use a stage table

- **A log that changes its order between boots cannot use a stage table.**
  Positions are part of each entry, so a firmware that measures in a
  varying order (parallel device enumeration, for example) gives a
  different position each boot. Sign register values instead: a document
  without stage entries is judged on the final PCR values alone, as before.
- **A table fits one firmware version.** Each release that changes an
  event needs a new signed table, as it needs new register values.
