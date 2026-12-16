# Recorded CCA token

- `tf-rmm-cca-token.cbor`: a CCA attestation token TF-RMM produced on the
  Arm FVP (platform profile `http://arm.com/CCA-SSD/1.0.0`, ES384).
- `tf-rmm-cpak.pub`: the public half of the platform attestation key (CPAK)
  that signed its platform token.

Source: github.com/veraison/ccatoken, `realm/testvectors/tf-rmm/`
(`cca_token.cbor`, `cca_platform.pub`) at commit
56aad63338ea6214e270035ce147597295e97722, Apache License 2.0. Both files are
copied unchanged. No private key is copied.
