# ACME Issuance — User Guide

> **Status: NORMATIVE** · Feature: `acme-issuance` · Repo: `go-xkms` · Last verified: 2026-12-27

## Prerequisites

- An `xkmsd` with a CA and the ACME server enabled, and its directory URL.
- The CA bundle in your trust store — see
  [`../trust-bootstrap/user.md`](../trust-bootstrap/user.md). ACME will not save
  you here: you must already trust the server you are asking for certificates.
- `trusted-acme-client` on your PATH, or any standard ACME client.

## You can use any ACME client

The server implements RFC 8555. `certbot`, `lego`, `caddy` and everything else
work against it, pointed at the directory URL:

```
https://acme.example.com:8443/acme/directory
```

`xkmsd` serves ACME on its own HTTPS listener (`acme.https_addr`), not under the
REST API. The host and port here are the ones `acme.external_url` names.

Use `trusted-acme-client` when you want the parts that are not in the standard —
`enroll-01` hardware enrollment, and device attestation.

## First run

Write the account to the client's config file, by default
`~/.trusted-acme-client.yaml`. `key` chooses the account key's algorithm and
curve:

```yaml
accounts:
  prod:
    directory: https://acme.example.com:8443/acme/directory
    email: ops@example.com
    key:
      algorithm: ECDSA
      store: software
      ecc:
        curve: P-384
    trusted_roots:              # PEM text of the CA that signed the server's TLS certificate
      - |
        -----BEGIN CERTIFICATE-----
        ...
        -----END CERTIFICATE-----
```

`trusted_roots` is needed for an `https://` directory: the client does not use
the system's trusted roots.

`trusted-acme-client account add` checks the same settings given as flags, but
it does not save them. `trusted-acme-client account list` shows the accounts the
config file holds.

An ACME account key is a standing authority to obtain certificates. This client
keeps it in process memory and never writes it to disk, so each command that
requests a certificate registers a new account. It has no TPM or PKCS#11
backend for account keys, so `--key-store tpm2` and `--key-store pkcs11` are
refused.

## Getting a certificate

Certificates are named specs in your config file — subject, SANs, key
parameters and challenge type live there, so the commands stay short:

```
trusted-acme-client cert show    web-prod
trusted-acme-client cert request web-prod
trusted-acme-client cert show    web-prod   # now with the issued certificate
```

Always configure a `deploy` block in the spec:

```yaml
certificates:
  web-prod:
    account: prod
    subject:
      cn: web.example.com
    sans:
      dns: [web.example.com]
    key:
      algorithm: ECDSA
      store: software
    challenge: http-01
    deploy:
      cert_path: /etc/ssl/web/cert.pem
      key_path: /etc/ssl/web/key.pem
    renewal:
      auto: true
      days_before: 30
```

Give the spec a `deploy` section with `cert_path` and `key_path`. `cert
request` then writes the certificate and its private key there. The client
keeps the certificate between commands, but not the key: without a `deploy`
section the key is lost when the command ends, and a later `cert deploy` fails
and writes nothing. To get a usable certificate then, add the section and run
`cert renew`.

Renewal, by hand or by service:

```
trusted-acme-client cert renew web-prod
trusted-acme-client service start
trusted-acme-client service status
```

`service start` runs in the foreground and checks once every 24 hours.

Revocation is done by the CA operator, by serial number:

```
xkmsctl acme --acme-server https://ca.example.com:8443 cert revoke <serial>
```

`trusted-acme-client cert revoke`, run as a command of its own, finds the
record but fails. The account key is not kept, so the command signs with a new
one, and `xkmsd` refuses a key that holds no authorization for the
certificate's names ([cli.md](cli.md#trusted-acme-client-cert)).

## Choosing a challenge

| Challenge | Use it when | What it needs from you |
|---|---|---|
| `http-01` | the name resolves to a host you control on port 80 | that port reachable from the server; `challenge.http01.host` (env `ACME_CLIENT_CHALLENGE_HTTP01_HOST`) binds one interface, empty binds all |
| `dns-01` | you control DNS, or the host is not publicly reachable | an ACME client that writes the `_acme-challenge` TXT record. `xkmsd` checks the record; `trusted-acme-client` does not write it, so use another ACME client for this challenge |
| `device-attest-01` | the key is in a device that can attest to it | the device |
| `enroll-01` | the thing being certified is a TPM | the TPM, and its EK chain trusted by the CA |
| `endorse-01` | an existing trusted party vouches for the requester | evidence from the device's hardware root, an EAB credential, and on `xkmsd` an admin's approval of the device's endorsement request. See [endorse-01 needs hardware evidence](#endorse-01-needs-hardware-evidence) |

### endorse-01 needs hardware evidence

An account binding alone does not certify an endorsement key. The device's
answer must carry evidence from its hardware root of trust. `xkmsd` has no
evidence format of this kind yet, so if you use endorse-01 today, opt out for
each tenant whose devices use it:

1. Make sure the ACME accounts belong to a tenant. An account belongs to a
   tenant when it registered with an EAB of that tenant, and it cannot be moved
   later: registering its key again returns the same account. An account
   without a tenant cannot opt out. Replace it:

   1. Create a tenant, and in it an EAB of purpose `endorse-01` for the device:
      `POST /api/v1/tenants/{id}/eab` with `purpose` and
      `device_info.ek_public_key_hash`, the hexadecimal SHA-256 of the EK public
      key in PKIX DER form. The answer holds the key ID in `id` and, this once
      only, the MAC key in `mac_key` (base64url).
   2. Create a new account key. An EAB binds one account, so each account needs
      its own.
   3. Switch the client to the new key and the EAB. With the Go client
      (`pkg/acme/client`), pass the key as `Params.AccountSigner`, the key ID as
      `Params.EABKeyID` and the decoded MAC key as `Params.EABHMACKey`. The
      client sends the EAB when it registers the account.
   4. Check that the EAB was used: `xkmsctl acme eab get --tenant <id> <kid>`
      shows the status `used`. Opt the tenant out once it does.
2. As an administrator who holds `acme_endorsements:waive_evidence` (Admin and
   Owner do) and `tenants:update`, set `waive_endorse_evidence` on the
   tenant. The server must keep its ACME audit trail, which is on unless
   `acme.audit.enabled` is `false`: it refuses the change without one. An update
   replaces the tenant's other settings, so read them first and send them back
   with the change:

   ```bash
   tenant=$(curl -fsS "$XKMSD_URL/api/v1/tenants/acme-corp" \
     -H "Authorization: Bearer $TOKEN") &&
   update=$(printf '%s' "$tenant" | jq -ce '
     if (.tenant | type) == "object"
     then {settings: ((.tenant.settings // {}) + {waive_endorse_evidence: true})}
     else error("the answer holds no tenant") end') &&
   printf '%s' "$update" |
     curl -fsS -X PUT "$XKMSD_URL/api/v1/tenants/acme-corp" \
       -H "Authorization: Bearer $TOKEN" \
       -H "Content-Type: application/json" \
       --data-binary @-
   ```

   Nothing is sent when the tenant cannot be read or the answer holds no
   tenant.

After an upgrade to a version with this check, do it at once. Until it is set,
endorse-01 challenges of that tenant are refused. Certificates that were
already issued are not affected.

With the opt-out, the server does not know that the key lives in genuine
hardware: the EAB and the approval are all that vouch for it. The audit record
of each such certificate says `hardware_evidence: not required`. Evidence that a
device sends is still verified, and refused when it fails; a certificate issued
with it is recorded as `verified` with `evidence_policy: optional`. Set the value to
`false` to require evidence again.

## Enrolling hardware

This is the path the platform uses to admit a node. Devices, like
certificates, are named specs in the config file — configure the account,
the TPM, the common name and the identifier once under `devices.<name>`,
then act on the name:

```yaml
devices:
  node-07:
    account: prod
    common-name: node-07.example.com
    identifier: node-07.example.com
    tpm:
      config:
        device: /dev/tpmrm0
```

```
trusted-acme-client device enroll node-07
```

The server sends a challenge only the real TPM can answer: it encrypts a secret
to the TPM's endorsement key, and the TPM must activate it. Nothing you can type
substitutes for the hardware.

To get a certificate for a key that provably lives in the machine's TPM:

```
trusted-acme-client device attest node-07
```

The TPM holds the key under its Platform SRK. The device's IAK certifies it
for the challenge, and the server issues only for the key it certified. The
IAK certificate must already be installed in the TPM. This proves where the
key lives, not the machine's measured boot state: PCRs are not part of the
evidence.

`tpm` is optional; leaving it unset opens go-xkms's own simulator-backed TPM2
defaults, which is development and testing only. A production spec always
sets `tpm.config.device` to an already-provisioned TPM — see
[cli.md](cli.md#trusted-acme-client-device).

## Joining a cluster with attested enrollment

When a cluster is configured with attested Raft enrollment, joining nodes get
their certificates through this feature automatically:

```yaml
cluster:
  raft_enrollment:
    key_backend: tpm2
    acme:
      enabled: true
      directory_url: "https://node1.example.com:8443/acme/directory"
      challenge_port: "8080"
```

Two things surprise people: `directory_url` is **required on joining nodes and
ignored on the first node** (which issues in-process), and `challenge_port` is a
port the *joining node listens on for the server to dial back to* — so it has to
be reachable from the server, not just open locally. The server always dials
8080, the default: set another value only when 8080 is forwarded to it. The listener binds `server.host`, so a
node pinned to one interface serves the exchange on that interface only.

## Browsing the API interactively

xkmsd serves the admin web UI at `/admin-ui` on its unified mTLS listener
(`cmd/xkmsd/admin.go:53`, `:112`). Open it in a browser that presents a client
certificate bound to a qrdb user:

```
https://kms.example.com/admin-ui/
```

xkmsd does not serve Swagger UI or the raw OpenAPI specs. The specs are in the
source tree, at `pkg/acme/api/swagger/openapi/acme-api.yaml` and
`admin-api.yaml`, for tooling that consumes OpenAPI directly. An embedder that
runs the library `MultiProtocolServer` gets them at `/docs` and `/openapi/*`
behind admin authentication ([api.md](api.md#interactive-documentation-swagger-ui)).

## Troubleshooting

| What you see | What it means | What to do |
|---|---|---|
| `badNonce` on every request | the client is not reading the `Replay-Nonce` header | use a compliant client; nonces are single-use |
| doubled path in the directory, `/acme/acme/...` | the server's `acme.external_url` already ends in the ACME path | set `acme.external_url` to scheme, host and port only; the client is fine |
| `rejectedIdentifier` on new-order | the identifier is blocklisted, is not under a public suffix, or (for an IP) is in a reserved/loopback range | check `acme.policy` in the server config, or request an identifier the policy allows |
| `caa` error | a CAA record forbids this CA outright, restricts issuance to a different ACME account (`accounturi`) or challenge type (`validationmethods`, RFC 8657) than this request used, has a malformed `accounturi`/`validationmethods` value, or the server could not determine the CAA RRset at all (DNS failure fails closed, RFC 8659 §5.1) | fix the CAA record — issuer domain, `accounturi`, or `validationmethods` — to allow this CA, this account, and the challenge type you're using; or retry once DNS is reachable |
| `rateLimited` | per-client request cap hit — the whole ACME surface is capped per client IP and per tenant, new-account per client IP, and new-order, finalize and failed validations also per verified account | back off; the response carries `Retry-After` |
| HTTP 413 with a `malformed` problem | the request body is larger than 256 KiB | a normal ACME request is far smaller; for a TPM enrollment finalize, the platform's boot event log is unusually large |
| `malformed`: "Order has N identifiers; at most 100 are allowed" | a single new-order listed more than 100 identifiers | split the names across several orders |
| `orderNotReady` on finalize | an authorization is still pending | complete the challenge first |
| `malformed` on finalize: "CSR does not match order identifiers" | the CSR's Common Name and DNS/IP SANs are not exactly the order's identifiers | regenerate the CSR from the order |
| `badCSR` on a `device-attest-01`/`enroll-01` CSR finalize | the CSR has no RFC 4043 `permanentIdentifier` otherName (OID `1.3.6.1.5.5.7.8.3`) in its `subjectAltName` | the identifier is never read from the Common Name; encode it as the otherName |
| `rejectedIdentifier` on the finalize of a `permanent-identifier` order: "is not authorized by the order" or "do not match the order's authorized identifiers" | the CSR carries a DNS/IP SAN, or a permanent identifier value, the order did not authorize | regenerate the CSR with only the names the order's identifiers list |
| `badCSR` on a `dice` `device-attest-01` finalize: "the possession request nonce is not this order's challenge" or "no UCCS evidence extension" | the possession request was minted for another order, or without its UCCS evidence | mint the request for this order: its `eat_nonce` is SHA-256 of this order's key authorization (`acmeclient.DeviceAttest` does this) |
| `unauthorized` on a `dice` `device-attest-01` challenge: "provisioning record does not authorize this attestation" | the server has no device registry (a stock `xkmsd` has none), the device's UEID has no provisioning record, or the record names another key or DeviceID certificate | enroll DICE devices through a server whose embedder supplies a `DeviceResolver`, and provision the device in that registry before it enrolls |
| `unauthorized` on a `dice` `device-attest-01` finalize: "no longer authorizes the attested key" | the device's provisioning record was deleted or re-keyed after its challenge was validated | restore the record, or start a new order so the device attests against the current one |
| `badCSR` on a `dice` `device-attest-01` finalize: "is not the attested SPKI" | the request is for a key other than the one the device registry vouched for at the challenge | sign the request with the device's alias key; on the endorsement path that is the DeviceID certificate's key |
| `enroll-01` never completes | the TPM's EK does not chain to a manufacturer root the CA trusts | import the manufacturer chain server-side |
| `badCSR` on an `enroll-01` finalize: "is not the one that passed enroll-01 credential activation" | the TCG-CSR-IDEVID is built around an endorsement key or IAK other than the one the credential was activated for | submit the same TCG-CSR the challenge served; build it from the TPM that answered the challenge |
| `unauthorized` on an `endorse-01` challenge | EAB is required by default and the account has no EAB of purpose `endorse-01`, or its EAB does not name this EK (`deviceInfo.ekPublicKeyHash`) | register the device's EK with an `endorse-01` EAB. On a closed lab server only, `acme.endorse_eab_required: false` waives the requirement |
| an `endorse-01` challenge becomes `invalid`: "endorse-01 requires hardware evidence" | the answer carried no evidence, and the account's tenant did not opt out or the account has no tenant | send evidence, or [opt out for the tenant](#endorse-01-needs-hardware-evidence), then start a new order |
| `unauthorized` on an `endorse-01` finalize: "No admin of the account's tenant has approved this EK" (or "this endorsement request") | no admin approved the endorsement request the device showed, or the approval is for another request | have an admin of the tenant approve that request, then finalize again |
| `badCSR` on an `endorse-01` finalize: "was validated by ..." | an endorse-01 authorization finalizes only as an EK certificate; the request was another kind (a TCG-CSR-IDEVID, a device-attest-01 request) | send the EK-certificate CSR |
| `xkmsd` will not start with `device_attest01: true` | no trust anchor is configured, or an anchor file is missing or holds no PEM certificate | set `acme.challenges.device_attest.tpm_roots` and/or `dice_roots` to PEM files of the CAs that vouch for your devices. `dice_roots` only anchor DeviceID certificates a device registry returns; on their own they authorize no DICE device |
| `incorrectResponse` on a `device-attest-01` challenge answered with `{}` | the client must POST `{"attObj": "<base64url CBOR>"}`; the server never contacts the device | use a client that follows draft-ietf-acme-device-attest (`acmeclient.DeviceAttest`) |
| `connection` error `"Challenge validation failed: connection failed"` for a device on a private network | the server refuses to contact loopback, private (10/8, 172.16/12, 192.168/16, fc00::/7) and link-local targets by default, so a client cannot aim it at the server's own network | on a lab network, set `acme.challenges.allow_private_targets: true` (env `XKMS_ACME_CHALLENGES_ALLOW_PRIVATE_TARGETS=true`); in production, give the device a public address. The server log carries the refused address |
| `incorrectResponse` `"Challenge validation failed: invalid validation target"` | the identifier the server would contact is not a bare hostname or IP: it carries a path, query, `@`, port or whitespace | use the device's hostname or IP as the `permanent-identifier`; the port is fixed: 8080 for challenges that contact a device, 80 for `http-01` |
| joining node hangs during enrollment | the server cannot reach port 8080 on the node, or 8080 does not lead to `challenge_port` | open or forward it, or fix the advertised address |
| `incorrectResponse` on challenge validation, right away instead of after a timeout | the `http01`/`dns01` circuit breaker is open — the verifier failed enough times recently that the server is failing fast instead of retrying a target it already knows is unreachable | fix or wait out whatever is unreachable (the target host, DNS); check `GET /acme/health` for the breaker's state and when it last tripped. Challenges the server refuses to send (a private or loopback target, an invalid host) never count toward it |
| a tenant administrator gets `404 Tenant not found` for another tenant's `/api/v1/tenants/{id}/...`, `404` for its accounts or certificates, or `403` on `POST /api/v1/tenants` and `GET /admin/audit` | the admin plane confines a tenant-scoped caller to its own tenant, and answers a foreign resource exactly as a missing one; creating tenants and reading the audit trail are platform operations (go-xkms#1225) | administer other tenants, create tenants and read the audit trail as a system-tenant (platform) administrator |
| finalize fails for a tenant-CA order specifically, other orders unaffected | the `kms` circuit breaker is open — the tenant KMS signer is unreachable | check the KMS backend; `GET /acme/health` reports the `kms` breaker |
| `GET /acme/directory` or `GET /acme/ca-bundle` returns a `Warning: 110 - "Response is stale"` header | the `storage` breaker (CA/keystore access) is open and the server is serving its last known-good response instead of failing the request | check `GET /acme/health`'s `degradation.active`; `POST /acme/new-order` and the rest of the protocol are unaffected by this — only these two GET endpoints degrade |

Circuit breakers guard individual dependencies (the challenge verifiers, the
tenant KMS signer, CA-bundle storage access), not order creation:
`POST /acme/new-order` is never refused because a breaker is open. `GET
/acme/health` reports every breaker's state and whether the server is
currently serving degraded (cached) directory/CA-bundle responses. Both
xkmsd's embedded ACME listener and a standalone `TrustedCA` deployment, which
serves the report at `/health`, wire this the same way: `http01`/`dns01`
appear once a challenge verifier for that type is configured, and `storage`
is always present. Configure the breakers and the degradation cache under
`acme.resilience` (xkmsd) or `acme.resilience` in `TrustedCAConfig` (the
standalone deployment) — the same fields, same defaults, in both.

## Where to go next

- Operating the CA behind ACME: [`../certificate-authority/user.md`](../certificate-authority/user.md)
- Trusting the server in the first place: [`../trust-bootstrap/user.md`](../trust-bootstrap/user.md)
- What TPM attestation actually proves: [`../tpm2/user.md`](../tpm2/user.md)
