# Publisher identity

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-22
> Conflicts with this document are defects. Fix them here first.

## Scope

Anyone may publish a plugin under a DNS name they control. This row issues the publisher certificate through ACME after a DNS-01 challenge, with the signing key in a KMS backend or a hardware token, never a key file. A verified publisher is decided above this row; here the certificate states only that the holder controlled the name.

## Acceptance

A publisher certificate for a DNS name is issued only after a DNS-01 challenge for that name, names a key held in a KMS backend or a hardware token, never a key file, and its revocation refuses every package it signed from that time. The certificate states only that its holder controlled the name; a verified publisher is decided above this row. No algorithm is fixed: the certificate's key algorithm and the issuer's signature algorithm are parameters per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)). Seams: consumes `acme-issuance`; provides go-quicbaas `plugin-admission` and `plugin-revocation`.

## The publisher order

An ACME client orders a publisher certificate with the newOrder profile `publisher` (draft-aaron-acme-profiles); the directory lists it in `meta.profiles`.

- **The order** names exactly one `dns` identifier in canonical form: lower case, no trailing dot, no wildcard. Anything else is refused (`malformed`, or `rejectedIdentifier` for a wildcard).
- **The challenge**: the order's authorization offers `dns-01` only. When `dns-01` cannot be offered, the order is refused. The server only reads the `_acme-challenge` TXT record, so the publisher may serve it from any DNS provider.
- **Finalize** refuses (`unauthorized`) unless every authorization of the order is valid for that name and was validated by `dns-01` and by no other challenge type. The CSR must name that DNS name and nothing else.
- **The certificate** is issued under the `publisher` certificate profile (`pkg/ca/profile_publisher.go`):
  - Key usage digitalSignature, extended key usage codeSigning; not a CA.
  - The subject is the DNS name as its one common name; the issued certificate adds the tenant as its organizational unit.
  - Exactly one dNSName, equal to the common name, and no other subject alternative name. A requested name of any other type is refused, including one the parsed CSR would drop.
  - Lifetime: 365 days by default, 460 at most.
  - The key algorithm is the CSR's and the signature algorithm the issuing CA's. The profile fixes neither.
- **Verification**: before delivery the server checks that the certificate chains to the CA that signed it, for the codeSigning usage, and that the global CA's revocation store reports it unrevoked.
- **Generic issuance** (SignCSR on REST, gRPC and MCP) refuses the `publisher` profile: only ACME finalize, after `dns-01`, reaches it.

Not yet in place (later slices of this row):

- the key-residency check: a KMS backend key or a hardware-token attestation, never a key file. Until it exists, finalize refuses every publisher order (`unauthorized`) and the order stays `ready`;
- revocation refusing every package signed from the revocation time.
