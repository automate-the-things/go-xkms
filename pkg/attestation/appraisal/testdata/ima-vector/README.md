# Independent IMA test vector

`binary_runtime_measurements` is an IMA binary measurement list in the
kernel's format, and `vector.json` its quoted register values and signed
file digests. They were written by a separate program, not by
`appraisaltest.IMAList`, so a wire-format or extension mistake shared by
that fixture and the Verifier fails `TestAppraise_IndependentVector`.

How they were built:

- Registers 0 to 9: `SHA256("independent vector pcr <n>")`.
- Each entry (ima_fs.c `ima_measurements_show`): register 10 as a
  little-endian u32; the 20-byte SHA-1 of the template data; the template
  name, length-prefixed; the template data, length-prefixed.
- Template data (ima_template_lib.c): `d-ng` = `"sha256:\0"` + digest, then
  `n-ng` = path + NUL, then for `ima-sig` the signature; each field
  prefixed by its little-endian u32 length.
- Entries: `boot_aggregate` (ima-ng) = `SHA256(PCR0 || ... || PCR9)`;
  `/usr/bin/bash` (ima-ng) = `SHA256("bash")`; `/usr/lib/libc.so.6`
  (ima-sig, a 32-byte signature) = `SHA256("libc")`;
  `/usr/lib/a file, spaced` (ima-sig, empty signature) = `SHA256("spaced")`,
  recorded as `/usr/lib/a_file,_spaced`: the kernel writes each space of
  `n-ng` as `_` (ima_template_lib.c `ima_write_template_field_data`).
- Register 10: from zero, `PCR = SHA256(PCR || SHA256(template data))` per
  entry, the SHA-256 bank's extend.

It is not a list recorded on a Linux host: no such host and TPM were
available when it was made. A recorded list and quote (docs/SPEC.md row
`ima-evidence`, Acceptance) are still to be added beside it.
