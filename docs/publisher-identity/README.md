# Publisher identity

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-29
> Conflicts with this document are defects. Fix them here first.

## Scope

Anyone may publish a plugin under a DNS name they control. This row issues the publisher certificate through ACME after a DNS-01 challenge, with the signing key in a KMS backend or a hardware token, never a key file. A verified publisher is decided above this row; here the certificate states only that the holder controlled the name.

## Acceptance

A publisher certificate for a DNS name is issued only after a DNS-01 challenge for that name, names a key held in a KMS backend or a hardware token, never a key file, and its revocation refuses every package it signed from that time. The certificate states only that its holder controlled the name; a verified publisher is decided above this row. No algorithm is fixed: the certificate's key algorithm and the issuer's signature algorithm are parameters per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)). Seams: consumes `acme-issuance`; provides go-quicbaas `plugin-admission` and `plugin-revocation`.

## The publisher order

The newOrder profile `publisher` (draft-aaron-acme-profiles) is defined but not offered yet: no issuance path can show that the CSR key is held in a KMS backend or a hardware token. Until it can, the directory leaves `publisher` out of `meta.profiles`, newOrder refuses it (`invalidProfile`) before any authorization exists, and no publisher certificate is issued, so no client provisions DNS for a certificate it cannot obtain.

- **The order**, once offered, names exactly one `dns` identifier in canonical form: lower case, no trailing dot, no wildcard.
- **The challenge** is `dns-01`. The server only reads the TXT record at the absolute name `_acme-challenge.<name>.` (with the trailing dot, so no resolver search domain is tried), so the publisher may serve it from any DNS provider.
- **Finalize** of an order naming the `publisher` profile refuses (`unauthorized`) unless every authorization of the order is valid for that name and was validated by `dns-01` and by no other challenge type. The CSR must name that DNS name and nothing else and meet the profile's rules (`badCSR` otherwise). Even then finalize refuses (`unauthorized`) for want of residency evidence, and the order stays `ready`.
- **The certificate profile** `publisher` (`pkg/ca/profile_publisher.go`):
  - Key usage digitalSignature, extended key usage codeSigning; not a CA.
  - The subject is the DNS name as its one common name; the issued certificate adds the tenant as its organizational unit.
  - Exactly one dNSName, equal to the common name, and no other subject alternative name. A requested name of any other type is refused, including one the parsed CSR would drop.
  - Lifetime: 365 days by default, 460 at most.
  - The key algorithm is the CSR's and the signature algorithm the issuing CA's: the `signature-algorithm` of the first key of the identity that signs, a named issuer included, or the default of its key when none is named. The default configuration's `ECDSA-SHA256` beside a key that cannot sign with it counts as none; any other algorithm of another key family is refused when the CA is constructed. An algorithm the key's backend rules out is refused before the CA is ready (`ErrInvalidConfig`): `gcpkms` states the one algorithm a signing key uses, and `tpm2` that of an RSA key with a fixed scheme; a backend that states none is not refused. The profile fixes neither.
- **Generic issuance** (SignCSR on REST, gRPC and MCP, and the CA's `SignCSR`, `SignCSRRaw` and `IssueCertificateWithProfile`) refuses the `publisher` profile, by name in any case and by alias (`403`, `PermissionDenied`, `forbidden`). No caller can name the DNS name it claims to control: only an issuance path that consumes a validated `dns-01` authorization will apply the profile.
- **`(*ca.CA).SignPublisherCSR`** is the one entry that signs under the profile. No transport calls it yet. Its caller must have consumed the `dns-01` authorization, which the CA cannot check; the CA checks the key:
  - `SignOptions.BoundKey` names a key of the CA's keystore, in the tenant `SignOptions.TenantID`. Another tenant's key is refused as a missing one is (`ErrBoundKeyNotFound`).
  - The backend's own key listing must record the key for that tenant; the tenant the caller gives proves nothing. `awskms` records an owner for every key, and `tpm2` does when tenant scopes are configured. `gcpkms`, `azurekv`, `pkcs11` and `tpm2` without tenant scopes keep no owner: their keys belong to the `system` tenant, and a request for any other tenant is refused (`ErrBoundKeyNotFound`).
  - A KMS store (`types.IsKMSStore`: `tpm2`, `pkcs11`, `awskms`, `gcpkms`, `azurekv`) holds the key. The backend that signs with the key states this; the store type the caller gives proves nothing. Without a bound key or that statement the request is refused (`ErrPublisherKeyResidency`).
  - The key the listing records is the key that is opened. A PIV slot or a persistent handle in `SignOptions.BoundKey` can open another key than the one listed under its name, so the CA opens the listed entry itself and compares the public keys (`ErrPublisherKeyResidency` when they differ). `pkcs11` opens an entry by the `CKA_ID` of the object it listed, and an entry that does not resolve to one object is refused.
  - The key is the CSR's (`ErrBoundKeyMismatch` otherwise). The CA opens the key at its backend and compares it again right before it signs, and once more after the signature, when it also reads the listing again and opens the listed entry: a key replaced or deleted by then, or listed for another owner, is refused, and the signed certificate is neither logged, recorded, stored nor returned. `gcpkms` asks Cloud KMS for the key's current version each time, so a rotation made elsewhere counts. The key's issuance lock is held throughout, but a key can also change at its backend without that lock.
  - The certificate is not stored under its common name, so it never replaces a server's, another publisher's or the CA's own certificate of that DNS name. It is recorded by its serial number, with its tenant and key, and revoked by that number.
- **Tenant intermediates**: when a KMS service holds a single tenant-intermediate slot, issuance under a tenant intermediate is refused unless the slot holds exactly the selected intermediate's certificate. A serial number alone, or a selection with no certificate, is refused.

## Revocation

An image verifier (`image.NewVerifier`, SDK `NewImageVerifier`) needs a revocation source and refuses to be built without one (`ErrRevocationsRequired`). Once a signing certificate is revoked, every package it signs is refused with `ErrSignerRevoked`, and the refusal (`*image.SignerRevokedError`) carries the revocation time in `RevokedAt`.

- **Only a verified RFC 3161 timestamp from before the revocation** keeps an earlier package valid. A package with no verified timestamp is refused, because nothing proves when it was signed.
- **The second of the revocation counts as revoked**, because a timestamp usually has whole seconds. When the timestamp states an accuracy, its time plus that accuracy must be before that second.
- **A source that cannot be read refuses the package.** It is never taken as "not revoked".
- **`(*ca.CA).RevokedAt` is such a source** for the certificates that CA issued. It returns the time `Revoke` recorded on any node of the cluster. It looks certificates up by serial and reports one of another CA as not revoked, so the verifier's roots must be that CA's.
- **A verifier outside the CA's process** uses the SDK's `NewImageRevocationSource(client)`. It asks the server's `IsRevoked`, which answers over REST, QUIC, gRPC, the Unix socket, MCP and embedded, and needs the `certs:read` permission. The response carries the recorded time in `revoked_at` (`revokedAt` in protobuf JSON), and no time for a certificate that is not revoked. The same limit holds: the server knows only its own CA's certificates, so the verifier's roots must be that CA's.
- **An unusable answer refuses the package**: an unreachable server, a revocation store that cannot be read (an error on every transport, never "not revoked"), a revocation without its time (a server older than the field) and a time without a revocation.

Not yet in place (later slices of this row):

- the residency evidence in the finalize request: the reference of a KMS backend key, or a hardware-token attestation, never a key file;
- the ACME issuance path that consumes the `dns-01` authorization and calls `SignPublisherCSR`; then the directory offers the profile;
- verification before delivery that the certificate chains to its issuer for codeSigning and is unrevoked.
