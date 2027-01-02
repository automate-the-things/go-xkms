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
clientAuth, never a CA), `document-signing` (a key that signs documents: the
`--cn` name only, no `--sans`), and whatever else this CA is configured with. Getting it wrong produces a certificate that validates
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

## Keep the CA when a deployment is wiped and created again

A CA key in the data directory is deleted with it. The next start makes a new
root, and every client that trusts the old one refuses the server. To delete a
deployment and create it again without touching its clients, hold the root key
outside the data directory, in one of the four ways below, and start the new
deployment from the same configuration. The new server then presents a chain to
the same root key, over REST and gRPC, and certificates issued before the wipe
still verify.

Keep the root's `subject` unchanged: clients match the root by its name and its
key. Each example is the root's entry in the server configuration. In the first
three, `ca.selected-ca: 0` selects that root.

**An HSM (PKCS#11).** The key is in the token, and a new deployment finds it
there by its name, the root's `cn`. The server binary needs the `pkcs11` build
tag.

```yaml
ca:
  enabled: true
  selected-ca: 0
  identity:
    - subject:
        cn: "example-root-ca"
      valid: 10
      is-root: true
      max-path-length: 1
      keys:
        - algorithm: "ECDSA"
          key-type: "CA"
          store: "pkcs11"
          ecc:
            curve: "P-256"
backends:
  pkcs11:
    enabled: true
    library: "/usr/lib/softhsm/libsofthsm2.so"
    token: "ca-root"
    pin: credential://pkcs11-user-pin
```

**A TPM.** The key stays in the TPM at a persistent handle you choose, on the
same machine. Pick one from `0x81000000` to `0x817FFFFF` that nothing else uses
(`0x81000001` is the storage root key). Clearing the TPM deletes the key.

```yaml
ca:
  enabled: true
  selected-ca: 0
  identity:
    - subject:
        cn: "example-root-ca"
      valid: 10
      is-root: true
      max-path-length: 1
      keys:
        - algorithm: "ECDSA"
          key-type: "CA"
          store: "tpm2"
          tpm-persistent-handle: 0x81000120
          ecc:
            curve: "P-256"
backends:
  tpm2:
    enabled: true
    device_path: "/dev/tpmrm0"
```

**AWS KMS.** The key is found again through its alias, `alias/<cn>`. The TLS
server key is in AWS KMS too, under `alias/<tls.server_cn>`. An alias takes only
letters, digits, `/`, `_` and `-`, so neither the root's `cn` nor
`tls.server_cn` may have spaces or dots. `custody: "external"` lets a new
deployment take over both keys. Without it, the server does not start when AWS
KMS already has the TLS server key, and the error names the key and the setting.
The server needs the `kms:CreateAlias` permission: it does not start with a TLS
key that has no alias. It also needs `kms:ScheduleKeyDeletion`, to delete a key
that got no alias. Without that permission the start fails with the ID of the
key left behind. The next time the server makes the TLS key it first tries the
deletion again, and makes no other key until it succeeds. If the data directory
is wiped in between, or the server takes over another key, delete the key
yourself. The server binary needs the `awskms` build tag.

```yaml
ca:
  enabled: true
  selected-ca: 0
  identity:
    - subject:
        cn: "example-root-ca"
      valid: 10
      is-root: true
      max-path-length: 1
      keys:
        - algorithm: "ECDSA"
          key-type: "CA"
          store: "awskms"
          custody: "external"
          ecc:
            curve: "P-256"
backends:
  awskms:
    enabled: true
    region: "us-east-1"
    access_key: "<access key ID>"
    secret_key: credential://awskms-secret-key
```

**A TLS key in Azure Key Vault.** The server keeps using the version of its TLS
key that it made, took over or imported. A version that the vault's rotation
policy or somebody else adds is not used. Rotate the key through the server.

**Rotating the TLS key.** With any key store, a rotation through the server
makes a new key, `<tls.server_cn>--v2` at the first rotation. A running server
keeps its certificate and the old key. At its next start it issues a certificate
for the new key and uses that one. Restart every node after a rotation, and
disable or retire the old version only then. In a cluster whose CA key is in the
replicated key store, a rotation does not change the TLS key. The number of the
current version is in the data directory: after a wipe the server starts again
with the key named `<tls.server_cn>`.

**An offline root.** The server has the root's certificate and never its key.
The issuing CA below it is new after each wipe and waits for your signature.

```yaml
ca:
  enabled: true
  selected-ca: 1
  identity:
    - subject:
        cn: "Example Offline Root CA"
      valid: 10
      is-root: true
      certificate-file: "/etc/xkms/offline-root.pem"
    - subject:
        cn: "Example Issuing CA"
      valid: 5
      keys:
        - algorithm: "ECDSA"
          key-type: "CA"
          store: "software"
          ecc:
            curve: "P-256"
```

After the first start and after each wipe, bring the request to the offline key
and the certificate back. This needs no administrator, only access to the data
directory:

1. Start the server. It writes one request for each waiting CA to
   `offline-ca-requests` in the data directory. The file is named after the
   CA's `cn`: `Example_Issuing_CA-<16 hex digits>.csr.pem`. Every character
   other than a letter, a digit, `-` or `.` becomes `_`.
2. Sign each request with the offline key, as a CA certificate.
3. Create `offline-ca-issued` in the data directory and put the certificates
   there as PEM, one per file. The file names are free.

The server reads `offline-ca-issued` when it starts and every 5 seconds until
no CA waits. It then presents its CA-issued certificate, and creates the
administrator (`admin-cert.pem` and `admin-key.pem` in the data directory) if
there is none.

- Only the server's user can read `offline-ca-requests` and its files. Work as
  that user or as root.
- The server does not create `offline-ca-issued`. Its user must be able to read
  the directory and the files in it.
- A certificate that is refused stays in place, and the log says why
  (`offline CA: staged certificate not imported`). Replace the file.

`xkmsctl` does the same over the network, but both commands need an
administrator's certificate first. `xkmsd init` creates one before the first
start; without it there is none until the import is done. A waiting server
presents its bootstrap certificate, `unified-tls/cert.pem` in the data
directory. Your clients do not trust it; trust it for these two commands only.

```
xkmsctl --tls-ca unified-tls/cert.pem --tls-cert admin-cert.pem --tls-key admin-key.pem \
  ca requests > issuing.csr
xkmsctl --tls-ca unified-tls/cert.pem --tls-cert admin-cert.pem --tls-key admin-key.pem \
  ca import --cert issuing.pem
```

`pin` and `secret_key` take only a `credential://` reference, and the wipe
deletes the stored credential. Keep the value elsewhere. Start each new
deployment without the HSM or KMS backend and its CA, submit the value, then
start it with the full configuration. Both starts need these two settings:

```yaml
backend_pin:
  strategy: sealed
credentials:
  seal_strategy: barrier
```

```
xkmsctl credential submit --name pkcs11-user-pin --value "$PIN"
```

### Pin the root

Set `ca.expected-root-spki` once the first deployment has its root. A pinned
server never makes a new root key: if the key is missing or is another one, it
does not start. Without the pin, a wrong token or a cleared TPM gives you a new
root that no client trusts.

The pin is the hex SHA-256 of the root's public key (its DER
SubjectPublicKeyInfo):

```
openssl x509 -in root.pem -noout -pubkey | openssl pkey -pubin -outform der | sha256sum
```

```yaml
ca:
  expected-root-spki: "<64 hex characters>"
```

A refusal ends the server with one of these messages:

```
ca: root "example-root-ca" is pinned to <pin> but no root key exists; a pinned root key is never generated
ca: root "example-root-ca" is pinned to <pin> but its key is <other pin>
```

Bring the right key back (token, TPM, KMS account or certificate file). Remove
the pin only if you mean to replace the root and every client's trust file.

### What a wipe still loses

- **Revocations.** They are stored in the data directory. A certificate you
  revoked before the wipe is valid again until it expires. Give the
  intermediates a new key on each wipe, and keep leaf lifetimes short.
- **Key passwords.** A key password stored in the wiped directory is gone too,
  and a key that needs it cannot be used again. Keep a copy elsewhere.

## Store a certificate against a key

Issuance and storage are separate. If you issued elsewhere and want the
certificate kept with its key:

```
xkmsctl cert save web-tls web.crt
xkmsctl cert save-chain web-tls web.crt intermediate.crt
xkmsctl cert get-chain web-tls > web-chain.pem
xkmsctl tls get web-tls -o json
```

`cert save-chain` reads its files in the order given, leaf first. A file may
hold one certificate or a bundle of several: each is stored, and the command
prints how many. It refuses a file that holds a private key, a damaged block
or text after the last certificate, names it, and stores nothing.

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
| the server stops with "is pinned to … but no root key exists" or "but its key is …" | `ca.expected-root-spki` names a root key this server cannot find | see [Pin the root](#pin-the-root) |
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
