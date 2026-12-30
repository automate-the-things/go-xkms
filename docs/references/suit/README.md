# SUIT specifications

> **Status: REFERENCE** · Last verified: 2026-12-27
> Index of the IETF SUIT (Software Updates for Internet of Things) documents kept in `docs/references/suit/` or linked from it, and what uses each.

This project uses two SUIT documents. The algorithm profiles are kept here,
byte for byte as published; the manifest is linked. Both documents are approved
for the Standards Track and wait in the RFC Editor's queue. Each is pinned at
the revision below; compliance means this revision until the RFC is published.

- IETF draft-ietf-suit-manifest, revision 38, "A Concise Binary Object
  Representation (CBOR)-based Serialization Format for the Software Updates for
  Internet of Things (SUIT) Manifest", 4 November 2026. Not kept here, because
  it prints an example private key that a secret scan reports; read it at
  https://www.ietf.org/archive/id/draft-ietf-suit-manifest-38.txt. SHA-256 of
  the text this repository was written against:
  `6481bf689557c1521c7ada0052ddecf4bc400259e3332d94fe22060f910e6bf4`. The
  envelope, the authentication wrapper (section 8.3), the sequence number, the
  class id and the integrated payload of a tamper policy, a script and an
  unlock statement (SPEC row `hsm-self-defence`,
  [plan 2655](../../plans/2655.md) slice 1). Not yet implemented.
- `draft-ietf-suit-mti-23.txt` — IETF draft-ietf-suit-mti, revision 23,
  "Cryptographic Algorithms for Internet of Things (IoT) Devices", 22 July
  2025. The algorithm profiles of a manifest and their COSE identifiers: ESP256
  (`-9`) in section 3.2 and HSS/LMS (`-46`) in section 3.6. The same slice. Not yet implemented.

The other SUIT documents are not used here and not kept: RFC 9019 (the
architecture) and RFC 9124 (the information model), both Informational, and the
drafts on firmware encryption, trust domains, update management, reports and
network access.
