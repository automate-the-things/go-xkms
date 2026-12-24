# go-xkms threat model

> **Status: REFERENCE** · Repo: `go-xkms`

go-xkms is the platform's key and certificate service. One service holds:

- a key management service (KMS);
- an ACME certificate authority (RFC 8555) and the PKI around it;
- the hardware sealing strategies (TPM 2.0, PKCS#11, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault);
- a PKCS#11 module;
- WebAuthn, FIDO2 and PIV authentication factors;
- a registry of paired devices, and a backend that uses a paired phone to hold keys;
- SSH keys, host-key pins and SSH sessions;
- FROST threshold signing.

This threat model describes the product design. The release notes for your version list the controls it contains.

## Security properties the product provides

- **Key custody.** Keys are held by a backend: an HSM, a TPM or a cloud KMS. They are non-exportable wherever the backend allows it.
  - A key can carry its own policy. A policy field that the service cannot enforce is refused.
  - With role-based access control enabled, go-qrdb decides every request to a protected operation. The service does not start if access control is enabled and no authoriser is available.
- **A hardware-backed CA.**
  - Certificates are issued through ACME.
  - Three challenges serve devices. `endorse-01` is for TPM endorsement keys, `enroll-01` is for TPM enrolment (IDevID), and `device-attest-01` is for a key that the device attests, with TPM or DICE evidence.
  - Cluster admission is separate: go-quicraft admits a member by its key, not by its certificate.
- **Hardware sealing for the data barrier.** The go-qrdb root key can be sealed to a TPM, an HSM or a cloud KMS, so that unsealing it needs that hardware.
- **PKCS#11 with lockout.** Failures of the user PIN and of the security officer PIN are counted. The module charges an attempt before it checks the PIN. In remote mode the counter is stored by the server, so a restart of the process does not reset it.
- **A separate local administration channel.** The ACME administration socket maps the caller's UID and GID to a role, using peer credentials. A caller that matches no entry gets no role and is denied. The role is then judged by the same authorisation point as a network caller's.
- **Key versioning and rotation.** Keys can be rotated on request; older versions are kept. A version can be disabled, or retired, which destroys its material. Deletion of a key can be scheduled with a waiting time and cancelled during it.
- **FIPS mode.** The Go build and runtime settings (`GOFIPS140`, `GODEBUG`) select it; the service's configuration does not. In FIPS mode the service refuses weak hashes and older key-wrap methods, whatever the configuration says. With `GODEBUG=fips140=only` the Go standard library also refuses algorithms that are not approved.

## Scope

### Deployment models

- A standalone service (`xkmsd`), reached over the SDK transports with TLS. A caller authenticates with a client certificate or with a bearer token from a passkey or PIV login.
- A cluster of `xkmsd` nodes.
- Embedded in a platform service.
- The PKCS#11 module in `memory`, `file` or `remote` mode. `remote` mode talks to `xkmsd`.
- A client that uses a paired Android phone over USB. The SDK's `usb` transport connects to the phone; `xkmsd` does not listen on USB.
- Backends: a TPM, PKCS#11 HSMs, cloud KMS services and Vault.

### Assets

| Asset | Notes |
|---|---|
| CA signing keys (root and issuing) | Every certificate-based identity on the platform rests on them. |
| Tenant keys | They sign, encrypt and wrap data for every customer. |
| Backend credentials | Cloud KMS credentials, Vault tokens, PKCS#11 PINs, TPM authorisation values. |
| Sealed root-key blobs for go-qrdb | — |
| PKCS#11 token state | PINs, lockout counters and objects. |
| Factor registrations | WebAuthn credentials and PIV certificates. |
| ACME accounts and orders | — |
| Device records | They say which phone or device a tenant trusts, and which one is revoked. |
| SSH keys, host-key pins and `authorized_keys` entries | They give access to other hosts. |
| Escrowed keys | They are wrapped by the caller before they are sent to an escrow agent. |
| Cluster certificate authority | It signs the certificates that nodes use between themselves. |
| Trust roots | The service checks device and attestation certificates against them. |
| Audit trail | Evidence of who did what. |

### Actors

- **Legitimate:**
  - go-trusted-platform, which enrols devices;
  - go-quicbaas, which brokers credentials;
  - go-qrdb, which composes the sealing strategies;
  - local operators on the administration socket;
  - users with authentication factors;
  - go-xkey clients.
- **Adversaries:**
  - a device that forges or replays TPM evidence;
  - a tenant who tries to use another tenant's key;
  - a compromised client service;
  - an unprivileged local user on the service host;
  - an attacker who has compromised a cloud account;
  - a person who holds a lost or stolen paired phone;
  - a host that poses as an SSH server;
  - an operator of an escrow agent who tries to read the keys it stores;
  - a URL chosen by an attacker, which the service is made to fetch.

### Trust boundaries

1. **Network clients to the service:** TLS over the SDK transports, with a client certificate or a bearer token.
2. **A device to the CA:** TPM or DICE evidence crosses here during ACME challenges.
3. **A local operator to the administration socket.**
4. **The service to its hardware or cloud backend.**
5. **The service to go-qrdb,** for authorisation decisions and storage.
6. **The service to a paired phone:** an encrypted Noise session in which both sides prove their static key.
7. **One cluster node to another:** mutual TLS with certificates from a dedicated certificate authority.
8. **A local process to the sign server,** over a socket on the same host.
9. **The service to an outside host:** SSH servers, escrow agents, and hosts named in ACME orders and certificates.

### Entry points

- The ACME directory, new-order, challenge and finalize endpoints.
- The KMS operations: key management, sign, verify, encrypt, decrypt.
- The PKCS#11 `C_*` functions.
- Factor registration ceremonies.
- The administration socket and `xkmsctl`.
- The MCP endpoint, which serves the service's operations as tools. FIDO2 registration and login are not among them.
- Login, and the public pages that redeem an invitation.
- Device pairing, revocation and sharing.
- SSH keys and sessions.
- The sign server's socket.
- The Raft port of a clustered node.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing | A device presents forged or replayed evidence in `endorse-01`, `enroll-01` or `device-attest-01`, and the CA issues an identity to a non-genuine device. | `enroll-01` verifies the EK chain to a configured manufacturer root. The device then proves that the same TPM holds its attestation key. The key and the EK are compared again when the order is finalised. `device-attest-01` evidence covers a value derived from the challenge token, so an earlier answer is refused. `endorse-01` is authorised by an external account binding that names the endorsement key, unless the operator turns that requirement off; it does not make the TPM prove itself. | Trust in a device rests on the configured roots and, for `endorse-01`, on whoever issues the bindings. | Configure the manufacturer roots. Keep the binding requirement of `endorse-01` on, and issue a binding only for a TPM you have identified. |
| T2 | Elevation of privilege | The CA issues a certificate outside policy: a field that carries authority downstream (OU, SAN, organisation) chosen by the requester. | Issuance profiles. In a tenant's certificate the CA sets the first OU to the tenant ID and removes the other OUs, so the requester cannot choose them. | Downstream products trust these fields for roles and tenancy. | Use separate issuing CAs or profiles per purpose (nodes, agents, administrators). Review profiles before enabling them. |
| T3 | Elevation of privilege | A tenant uses another tenant's key, SSH key or token state. | The tenant comes from the caller's authenticated identity, not from the request. A request that names another tenant is refused. With access control enabled, go-qrdb also decides each request against the caller's roles. | Without access control, the service does not check roles: every authenticated caller may use the protected operations of its tenant. | Set `auth.enable_rbac: true`. Bind tenant roles narrowly, and review key policies. |
| T4 | Elevation of privilege | An unintended local user or container reaches the administration socket. | The caller's UID and GID, read from peer credentials, map to a role. | Inside user namespaces, a container's root may map to a host UID. | Set the socket's mode and owner tightly. Do not share the host's PID or user namespace with untrusted containers. Check how UIDs are mapped for containers on the host. |
| T5 | Information disclosure | Backend credentials are read from configuration or the environment. | A credential can be given as a reference (`credential://<name>`). The service resolves it at start from its sealed credential store. A phone or PIN reference that cannot be resolved is an error, never a literal value. | A literal credential in configuration bypasses this control. | Use references, never literals. Give cloud identities only the permissions they need. |
| T6 | Spoofing, Denial of service | A PKCS#11 PIN is guessed, or the lockout is reset by restarting the process. | A lockout counter that is charged before the PIN is checked. A damaged counter refuses the login. In `file` and `remote` mode it survives a restart. | A `memory`-mode counter resets on restart, and `memory` is the default. | Set `remote` mode in production. Keep `memory` mode for tests. Give the module's client identity to that one application only. |
| T7 | Information disclosure | In root-key mode (`ModeRootKey`) the root key and the key-encryption keys stay in the process's memory after one hardware unseal, and a memory disclosure exposes them. | The keys are held in locked memory. Per-operation mode (`ModePerOperation`) keeps the sealing key in the device. | Root-key mode trades exposure for speed, by design. | Use per-operation mode for high-value keys if the device is fast enough. Disable core dumps and encrypt swap on the service host. |
| T8 | Spoofing | Server-side request forgery: an ACME order or a certificate names a host inside your network, and the service connects to it. | ACME validation, and downloads of issuer certificates and revocation lists, use the same address guard. It checks every address after name resolution, on each connection and redirect, and refuses reserved ranges. Answers are limited in size. | The setting `acme.challenges.allow_private_targets` turns the address check off for ACME validation. | Leave `allow_private_targets` off in production. Restrict the service's outbound network access. |
| T9 | Spoofing | An authenticator registers without attestation, or with an AAGUID outside policy. | WebAuthn and FIDO2 registration into the factor registry. | An AAGUID is a claim, not a proof of the authenticator model. | Relying parties must not base access policy on the AAGUID alone. |
| T10 | Repudiation | A key operation cannot be traced to the user behind a service. | The audit trail is chained, and an operation whose audit record cannot be written fails. Decisions on the gRPC transport, and sensitive changes made in the service, are audited. Decisions on REST and MCP go to the structured log. | A platform service that calls for a user is recorded as itself. | Enable audit. Collect both the audit trail and the log, and forward them to an external store. Have each service record the user it acts for. |
| T11 | Denial of service | A key version is removed while data still needs it. | A rotation keeps the older versions. The current version cannot be retired. Deletion protection refuses removal. A scheduled deletion has a waiting time and can be cancelled. | A retired version cannot be recovered. | Turn on deletion protection for important keys. Retire a version only after its data has been re-encrypted. |
| T12 | Spoofing | A local process opens the USB device node and speaks to a paired phone, or poses as the phone. | The connection is a Noise session that needs the keys from pairing. Without them the client does not connect, and it never falls back to plain text. | — | Use udev rules to restrict the device node to the accounts that need it. |
| T13 | Spoofing | A lost, stolen or replaced phone is used to sign with the keys of its owner. | The phone is accepted only if its device record is active and holds the key that the session proved. The record is read again before every request, so a revoked phone is refused at the next one. A revoked device ID cannot be used again. | Signatures made before the revocation are not undone. | Revoke a lost phone at once. |
| T14 | Elevation of privilege | A user reaches the SSH keys or pins of another user or tenant. | Scope and owner are compared with the authenticated caller, in one place for every transport. A refusal looks the same as a missing item. | Every user of a tenant can address the items shared in that tenant. | Keep personal keys in the user scope. |
| T15 | Spoofing | A host poses as a known SSH server. | A host key that differs from its pin is always refused. A host without a pin is refused unless the caller confirms it. | The first confirmation is a decision of the user. | Import host-key pins before the first connection. |
| T16 | Elevation of privilege | A machine joins the cluster's internal network as if it were a node. | A cluster of more than one node always uses mutual TLS between nodes. The CA adds a node identity only to addresses listed in `cluster.peers`, and only after `enroll-01`. | `enroll-01` proves that a TPM holds the key, not that the TPM belongs at that address. | Keep `cluster.peers` exact. Restrict the Raft port to the nodes. |
| T17 | Spoofing | An authenticated machine calls sensitive operations after its software has changed. | The optional attested-caller gate checks the stored TPM evidence again on each gated call. The evidence is bound to the TLS connection and to a nonce that works once. | The gate is off by default, and works on a standalone node only. The PCR policy comes from the product that embeds the service. | Set `attestation.peer_gate: required` where callers have a TPM. |
| T18 | Information disclosure | An escrow agent reads the keys it stores. | The caller must wrap the key before escrow. The service returns it still wrapped. | Whoever holds the wrapping key can read the escrowed key. | Keep the wrapping key away from the escrow agent. |
| T19 | Elevation of privilege | A local process uses the sign server to sign with a key it should not use. | The socket accepts only the listed users and groups, for the listed operations and keys. Root is not accepted unless it is listed. | A listed process can sign anything with every key the server lists. | List one account per purpose. Do not share a signing account between services. |
| T20 | Spoofing | A stranger redeems an invitation and binds their own credential to a new account. | The token works once and has a limited lifetime. An unknown, expired or used token gets the same answer. | Whoever holds a live link can use it first. | Send the link over a channel you trust, and keep its lifetime short. |

## Out of scope

- The go-xkey client, which has its own model.
- Device firmware and its wire protocol (trusted-firmware).
- The security of cloud KMS providers and HSM vendor firmware.
- Security of the host operating system and physical security.
- The build and release process of the product.
