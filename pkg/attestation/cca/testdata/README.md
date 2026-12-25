# Recorded CCA token

- `tf-rmm-cca-token.cbor`: a CCA attestation token TF-RMM produced on the
  Arm FVP (platform profile `http://arm.com/CCA-SSD/1.0.0`, ES384): a
  tag-399 collection of an ES384 platform token and an ES384 realm token
  whose RAK is a raw P-384 point.
- `tf-rmm-cpak.pub`: the public half of the platform attestation key (CPAK)
  that signed its platform token.

Source: github.com/veraison/ccatoken, `realm/testvectors/tf-rmm/`
(`cca_token.cbor`, `cca_platform.pub`) at commit
56aad63338ea6214e270035ce147597295e97722, Apache License 2.0 (the public
key was added in `f7bb240c763c`, "adding TF-RMM public key"). Both files
are copied unchanged. No private key is copied.

SHA-256:

- `tf-rmm-cca-token.cbor` b40be114ea600d2149df6c44a1dddb512083d78d0111196bae378aafd8a4a222
- `tf-rmm-cpak.pub` 40df9999bc9b72e92d1e5c4c74b723a087332d78d30b58c423312abdb5c232f1

The token carries no CPAK certificate (a CCA token never does), so the
tests issue one over `tf-rmm-cpak.pub` from a vendor root generated at
test time.
