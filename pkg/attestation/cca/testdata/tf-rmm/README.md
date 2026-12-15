# Recorded CCA token (TF-RMM)

`cca_token.cbor` is a CCA attestation token recorded from TF-RMM (the
Arm CCA reference Realm Management Monitor) in the
`http://arm.com/CCA-SSD/1.0.0` platform profile: a tag-399 collection of
an ES384 platform token and an ES384 realm token whose RAK is a raw
P-384 point. `cca_platform.pub` is the public CPAK that signed its
platform token. Neither file holds key material beyond public keys.

Source: github.com/veraison/ccatoken (Apache-2.0), commit
`56aad63338ea`, `realm/testvectors/tf-rmm/` (the public key was added in
`f7bb240c763c`, "adding TF-RMM public key").

SHA-256:

- `cca_token.cbor` b40be114ea600d2149df6c44a1dddb512083d78d0111196bae378aafd8a4a222
- `cca_platform.pub` 40df9999bc9b72e92d1e5c4c74b723a087332d78d30b58c423312abdb5c232f1

The token carries no CPAK certificate (a CCA token never does), so the
tests issue one over `cca_platform.pub` from a vendor root generated at
test time.
