# Package signing

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Scope

A plugin package is an OCI artifact whose manifest digest is signed by its publisher key. This row verifies that signature and the package's provenance with the service that verifies images, and requires a transparency-log entry for each release. There is one signing and verification path, not a second one for packages.

Nothing of this row is built yet: no code in this repository signs or verifies a plugin package, and the transparency log has no entry type for one. The section below is the target.

## Acceptance

A plugin package is an OCI artifact whose manifest digest is signed by its publisher's key. The signature and the package's provenance verify through the same service as an image's (`image-signing`), the signer's certificate is a publisher certificate (`publisher-identity`), and each release has an entry in the transparency log (`transparency-log`) whose inclusion proof the verifier requires. There is one signing and verification path, not a second one for packages. No algorithm is fixed: the signature algorithm and the digests are named inside what is signed, per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default envelope: DSSE over an in-toto statement. Seams: provides go-quicbaas `plugin-admission` and `plugin-revocation`.
