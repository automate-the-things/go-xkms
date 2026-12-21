# Publisher identity

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-19
> Conflicts with this document are defects. Fix them here first.

## Scope

Anyone may publish a plugin under a DNS name they control. This row issues the publisher certificate through ACME after a DNS-01 challenge, with the signing key in a KMS backend or a hardware token, never a key file. A verified publisher is decided above this row; here the certificate states only that the holder controlled the name.

## Acceptance

A publisher certificate for a DNS name is issued only after a DNS-01 challenge for that name, names a key held in a KMS backend or a hardware token, never a key file, and its revocation refuses every package it signed from that time. The certificate states only that its holder controlled the name; a verified publisher is decided above this row. No algorithm is fixed: the certificate's key algorithm and the issuer's signature algorithm are parameters per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)). Seams: consumes `acme-issuance`; provides go-quicbaas `plugin-admission` and `plugin-revocation`.
