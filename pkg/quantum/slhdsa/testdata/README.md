# SLH-DSA reference vectors

Both files are extracts of the NIST ACVP sample vectors for SLH-DSA (FIPS 205),
joined with their expected results. They were taken from the copy that
`github.com/cloudflare/circl` v1.6.5 ships in `sign/slhdsa/testdata`. No value
was changed; `vsId` and `tcId` are the identifiers NIST gave them.

| File | ACVP mode | Content |
|---|---|---|
| `acvp-sigver-sha2-128s.json` | `sigVer` | every case of the SLH-DSA-SHA2-128s group for the external interface, pure form (`tgId` 19) |
| `acvp-keygen.json` | `keyGen` | the first case of each of the twelve parameter sets |

The private keys in `acvp-keygen.json` are published test values.
