# Attestation Verifier — Writing a stage table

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
entry with no stage name (`model`), a position no event log can hold (at or
past 65536), and two entries naming the same register and position, in one
layer or two.

The table must also carry the final PCR values, as every reference document
does, in at least one bank that holds both the entries' digests and the
final value of every register they name; upload refuses a table no bank can
appraise. The final values are compared whether or not the stages could be
judged, so a table can only add reasons to refuse a quote, and a final
value the quote proves wrong refuses it even without an event log, or when
the quote lacks another register the table names.

## How the Verifier reads it

1. The quote and the event-log replay must pass first. A table that names
   stages cannot be judged without an event log.
2. Each named stage is found by its register and position, **never by the
   text the event carries**: the replay proves an event's digest, register
   and order, not its text.
3. An event whose digest differs from the signed one, or a named event the
   log lacks, refuses the quote (`baseline: forged`) and is named by its
   stage.
4. When the baseline passes, every event of every replayed register makes
   one claim, in `firmware_stages` or `boot_stages`:
   - `measured`: an event the table names;
   - `unlisted`: an event no entry names, reported by register and
     position only, in the layer of the named event before it on its
     register. Its layer's result does not affirm (its executables warn).
     A quoted register the boot log records events for, which the replay
     left out only because the submitted launch log calls it a launch
     register (the Verifier is not configured with it), is `unlisted` by
     register alone, in the firmware layer.
     An unlisted event is a different answer from an altered one: the
     altered one refuses the quote.
   - `endorsed` or `absent`: a stage with no register, as above.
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

## List every event

Every event on every register the quote covers and the log replays is a
stage or is unlisted, separators included. Write an entry for each event
your firmware extends, or expect the layer to warn.

## When not to use a stage table

- **A log that changes its order between boots cannot use a stage table.**
  Positions are part of each entry, so a firmware that measures in a
  varying order (parallel device enumeration, for example) gives a
  different position each boot. Sign register values instead: a document
  without stage entries is judged on the final PCR values alone, as before.
- **A table fits one firmware version.** Each release that changes an
  event needs a new signed table, as it needs new register values.
