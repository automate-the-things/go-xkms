# Certificate Authority — User Guide

> **Status: NORMATIVE** · Feature: `certificate-authority` · Repo: `go-xkms` · Last verified: 2026-12-27

## Prerequisites

- A running `xkmsd` with a CA configured, and an authenticated session
  (`--token`, or client certificates).
- If you want the CA's signing key in hardware, that backend configured on the
  **server** — the choice is made at CA creation and cannot be changed later
  without a new CA.

If `ca` verbs report the CA as unavailable, this server has no CA configured.
That is a server-side change, not something the client can fix.

## First: get the trust bundle

Everything else depends on the client trusting the CA.

```
xkmsctl --server https://kms.example.com:8443 ca bundle > ca-bundle.pem
```

If you do not yet trust the server enough to run that command, use the trust
bootstrap path instead — DANE, an SPKI pin, or Noise — which verifies the bundle
out of band. See [`../trust-bootstrap/user.md`](../trust-bootstrap/user.md).
Fetching a bundle over an unverified connection and trusting it is the one
mistake this whole subsystem exists to prevent.

## Issue a certificate

Two ways, depending on where the private key should be generated.

**You already have a key and a CSR** — the key never moves:

```
xkmsctl ca sign-csr --csr node.csr --profile server --validity 90 --output node.crt
```

**You want the service to make both:**

```
xkmsctl ca issue --cn gateway.example.com --profile server \
    --sans DNS:gateway.example.com,DNS:gw.example.com \
    --algorithm ecdsa-p256 --validity 90 --output gateway.crt
```

`--profile` picks the extension set — `server`, `client`, `tls-peer` (one
certificate for a peer that both serves and dials mutual TLS: serverAuth and
clientAuth, never a CA), and whatever else this CA is configured with. Getting it wrong produces a certificate that validates
but is rejected for the wrong extended key usage, which is a confusing failure;
check the profile first.

`--validity 0` (the default) means "use the CA's default", which is usually what
you want. A validity longer than the issuer's remaining lifetime will not help
you — chains fail when the issuer expires.

## Check and revoke

```
xkmsctl ca status --serial 0a1b2c3d4e5f
xkmsctl ca revoke --serial 0a1b2c3d4e5f --reason 1
xkmsctl ca crl --output current.crl
```

Reason codes are RFC 5280's; `1` is `keyCompromise`, `0` is unspecified.
The CA refuses `7` and any number above `10`: RFC 5280 does not assign them.
Revocation is not retroactive to anything already trusting the certificate —
publish the fresh CRL where relying parties actually read it, or revocation has
no effect in practice.

`ca revoke` already refreshes the published CRL for you as part of the
revocation, so a fresh CRL is normally available immediately — you do not
need to also run `ca crl` afterward. `xkmsctl ca crl` forces a new CRL to be
signed even when the published one is still valid; a relying party that only
needs to *fetch* the current CRL, without forcing a new signature, can do so
directly:

```
curl -s -H "Authorization: Bearer $XKMS_TOKEN" \
    https://kms.example.com:8443/api/v1/ca/crl -o current.crl
```

Like every other `ca` verb, this needs the same authenticated session as
`xkmsctl` — there is no public route for it, unlike the bootstrap bundle.
`GET /api/v1/ca/crl` works from any `xkmsd` instance in a cluster — the
signed CRL replicates the same way the revocation itself does, so you do not
need to find the specific instance that processed the revocation.

## Store a certificate against a key

Issuance and storage are separate. If you issued elsewhere and want the
certificate kept with its key:

```
xkmsctl cert save web-tls web.crt
xkmsctl cert save-chain web-tls web.crt intermediate.crt
xkmsctl cert get-chain web-tls > web-chain.pem
xkmsctl tls get web-tls -o json
```

`tls get` returns the certificate and its chain only. The private key never
leaves the backend that holds it — a server process signs and decrypts
through that backend (or its own local key store), it never receives the key
material over this call.

Stored certificates belong to your tenant. `cert list` shows only your
tenant's certificates, and naming a certificate another tenant (or the
platform) stored reads as "not found". Two tenants can each keep a certificate
called `web-tls` without affecting each other. A key ID cannot contain `/`.

## Enrolling a device with a TPM

For hardware whose identity is a TPM endorsement key, the attestation key
certificate comes from device enrollment. No call issues one from a public key
alone, because that is no proof the key is in a TPM. Enrollment takes two calls:

1. `ca tcg enroll` (`POST /api/v1/ca/tcg/enroll`) sends the device's packed CSR
   and returns an enrollment ID and a challenge only that TPM can answer. It
   issues no certificate.
2. The device recovers the secret with TPM2_ActivateCredential, and
   `ca tcg enroll-complete` (`POST /api/v1/ca/tcg/enroll/complete`) sends it
   back within five minutes. The CA then issues the attestation key (IAK) and
   device identity (IDevID) certificates.

The EK certificate comes from the TPM's manufacturer or from the ACME challenge
`endorse-01`: the CA does not issue one from a bare public key, and `ca tcg`
issues no EK certificate and no standalone AK certificate.

The calls on every transport are in
[`api.md`](api.md#tcg-enrollment-tcgcaservice), and the attestation semantics
are in [`../tpm2/user.md`](../tpm2/user.md).

Before any device can enroll an IAK/IDevID (`ca tcg enroll`), the CA needs at
least one TPM-manufacturer trust anchor configured under
`ca.tcg-config.trust-anchors`, naming the PEM file(s) with the manufacturer's
root (and, concatenated into the same file, its issuing intermediate if it
has one). With none configured, enrollment refuses every device with
`ErrTCGEKCertUntrusted` — there is no lesser check it falls back to.

## Issue overlay identity certificates (SDK)

These are in-process only; see the API reference for why. The flow:

1. Create a name-constrained subordinate for a key you hold:
   `trustedCA.(SubordinateIssuer).IssueSubordinateCA(ctx, &SubordinateCARequest{...})`.
   - **Tunnel subordinate:** `PermittedIPRanges` covering the fabric, for
     example `198.51.100.0/24` and `fd00:4::/64`.
   - **SPIFFE subordinate:** `PermittedURIDomains: []string{"example.org"}`.
2. Sign the endpoint's or workload's CSR with
   `SignOptions{Profile: ProfileNameIPsecVTEP or ProfileNameX509SVID, Signer: <subordinate key>, IssuerCert: <subordinate cert>, SANS: <the names you decided>}`.
   - Whatever names the CSR asks for are ignored.
   - For a tunnel endpoint, optionally add
     `CreateAttestationEvidenceExtension(...)` to `ExtraExtensions`.
3. Verify with `ExtKeyUsageAny` for `ipsec-vtep`. The SVID verifies with
   serverAuth or clientAuth.

Scope SPIFFE IDs to a tenant path yourself, before you ask: the subordinate's
constraint binds only the trust domain.

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| CA verbs return "not implemented" or 404 | no CA configured on this server | server-side configuration |
| "not initialized" | the CA exists in config but was never created | run the init ceremony |
| certificate validates locally but peers reject it | wrong profile, or the peer got an unfiltered bundle | re-issue with the right `--profile`; for mixed-algorithm CAs give the peer the filtered bundle |
| chain building fails on the far end | the peer does not have the intermediate | ship the chain, not just the leaf |
| revocation "worked" but clients still accept the certificate | the CRL you generated is not where clients look | publish the new CRL |
| serial not found | wrong serial format | hex, no `0x`, no colons |
| `GET /api/v1/ca/crl` is missing a very recent revocation from another cluster node | the refresh-on-revoke CRL update is best-effort; it can lag replication under load | wait for `NextUpdate` to pass (the next read self-heals), or force it with `xkmsctl ca crl` / `POST /api/v1/ca/crl` |
| `ca tcg enroll` / `EnrollDevice` fails with "endorsement key certificate is not chained to a trusted tpm manufacturer root" | `ca.tcg-config.trust-anchors` is unset, or does not name the device's manufacturer | configure `ExternalRootPaths` with the manufacturer's root (and intermediate) PEM |
| `ErrCallerSANsRequired` signing an `ipsec-vtep` / `x509-svid` CSR | the profile takes names only from the caller | put the names on `SignOptions.SANS`; over the wire these profiles are not issuable |
| `ErrNameConstraintViolation` | a name falls outside the issuing subordinate's constraints | issue a name inside the constrained ranges or trust domain |
| enrollment fails with "does not carry the tcg-kp-EKCertificate extended key usage" | the EK certificate has neither anyExtendedKeyUsage nor the TCG EKU | this is the device's certificate, not a CA setting — get a conformant EK certificate from the manufacturer |

## Where to go next

- Automated issuance and renewal: [`../acme-issuance/user.md`](../acme-issuance/user.md)
- Trusting a server you have never met: [`../trust-bootstrap/user.md`](../trust-bootstrap/user.md)
- Putting the CA key in a TPM or HSM: [`../crypto-backends/user.md`](../crypto-backends/user.md)
