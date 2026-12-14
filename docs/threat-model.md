# go-xkms threat model

go-xkms is the platform's key and certificate service. One service holds:

- a key management service (KMS);
- an ACME certificate authority (RFC 8555) and the PKI around it;
- the hardware sealing strategies (TPM 2.0, PKCS#11, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault);
- a PKCS#11 module;
- WebAuthn, FIDO2 and PIV authentication factors;
- FROST threshold signing.

This threat model is built from the product design. It covers the product as an operator deploys it and as its users and client services use it. A control marked **planned** is part of the design; do not rely on it until the release notes for your version say it is available.

## Security properties the product provides

- **Key custody.** Keys are held by a backend: an HSM, a TPM or a cloud KMS. They are non-exportable wherever the backend allows it.
  - Each key carries its own authorisation policy.
  - That policy is decided by the platform's single authorisation point (go-qrdb), fails closed, and is audited.
- **A hardware-backed CA.**
  - Certificates are issued through ACME.
  - The device-attestation challenges `endorse-01` (TPM endorsement keys) and `enroll-01` (IDevID) make issuance the admission event for a device.
- **Hardware sealing for the data barrier.** The go-qrdb root key can be sealed to a TPM, an HSM or a cloud KMS, so that unsealing it needs that hardware.
- **PKCS#11 with lockout.** PIN failures are counted with a compare-and-swap counter. In remote mode, the counter lives in the server.
- **A separate local administration channel.** The ACME administration socket maps the caller's UID and GID to a role, using peer credentials. It is independent of network authorisation.
- **Key versioning and rotation.** Keys rotate automatically on a schedule, and older versions are kept so existing data can still be decrypted.
- **FIPS mode.** When it is active, only approved algorithms are used.

## Scope

### Deployment models

- A standalone service (`xkmsd`), reached over the SDK transports with mutual TLS.
- Embedded in a platform service.
- The PKCS#11 module in `memory`, `file` or `remote` mode. `remote` mode talks to `xkmsd`.
- A local `usb` transport to an attached device.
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
  - a malicious tool server or URL.

### Trust boundaries

1. **Network clients to the service:** mutual TLS over the SDK transports, plus the `usb` transport.
2. **A device to the CA:** TPM evidence crosses here during ACME challenges.
3. **A local operator to the administration socket.**
4. **The service to its hardware or cloud backend.**
5. **The service to go-qrdb,** for authorisation decisions and storage.

### Entry points

- The ACME directory, new-order, challenge and finalize endpoints.
- The KMS operations: key management, sign, verify, encrypt, decrypt.
- The PKCS#11 `C_*` functions.
- Factor registration ceremonies.
- The administration socket and `xkmsctl`.
- The outbound MCP tool client.
- The `usb` transport.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing | A device presents forged or replayed TPM evidence in `endorse-01` or `enroll-01`, and the CA issues an identity to a non-genuine device. | The EK chain is verified to a manufacturer CA. The IAK is bound to the EK. Issuance is the admission event. **Planned:** a configurable allowlist of EK manufacturer CAs, a freshness nonce in every credential activation, and refusal of software TPMs outside development. | Certificate issuance is admission, so trust in a device rests on the evidence policy. | Configure the EK manufacturer allowlist. Never accept software-TPM evidence in production. |
| T2 | Elevation of privilege | The CA issues a certificate outside policy: a field that carries authority downstream (OU, SAN, organisation) chosen by the requester. | A hardware-backed CA with issuance profiles. **Planned:** every authority-carrying field is set by the profile, never copied from the CSR. | Downstream products trust these fields for roles and tenancy. | Use separate issuing CAs or profiles per purpose (nodes, agents, administrators). Review profiles before enabling them. |
| T3 | Elevation of privilege | A tenant uses another tenant's key. | Per-key authorisation policy, decided by the single authorisation point; fail-closed and audited. | — | Bind tenant roles narrowly, and review key policies. |
| T4 | Elevation of privilege | An unintended local user or container reaches the administration socket. | The caller's UID and GID, read from peer credentials, map to a role. | Inside user namespaces, a container's root may map to a host UID. | Set the socket's mode and owner tightly. Do not share the host's PID or user namespace with untrusted containers. Check how UIDs are mapped for containers on the host. |
| T5 | Information disclosure | Backend credentials are read from configuration or the environment. | Credentials are given as secret references (`kms://`, `remote-kms://`) and resolved when they are used. | A literal credential in configuration bypasses this control. | Use references, never literals. Enable fail-closed resolution. Give cloud identities only the permissions they need. |
| T6 | Spoofing, Denial of service | A PKCS#11 PIN is brute-forced, or the lockout is bypassed by restarting the process. | A compare-and-swap lockout counter. In `remote` mode it is held in the server. **Planned:** in `file` mode, the counter is persisted before a PIN result returns. | A `memory`-mode counter resets on restart. | Use `remote` mode in production. Keep `memory` mode for tests. |
| T7 | Information disclosure | Sealing mode 2 keeps the root key and key-encryption keys in protected memory after one hardware unseal, and they are exposed by a memory disclosure. | Guarded memory. **Planned:** core dumps disabled, the process non-dumpable, keys in locked memory, and a per-key choice of mode 1 for high-value keys. | Mode 2 trades exposure for throughput, by design. | Use mode 1 for high-value keys. Disable core dumps and encrypt swap on the service host. |
| T8 | Spoofing | Server-side request forgery through outbound connections to tool servers. | Tool servers are set by the operator. **Planned:** an allowlist of tool-server URLs. | — | Restrict the service's outbound network access. |
| T9 | Spoofing | An authenticator registers without attestation, or with an AAGUID outside policy. | WebAuthn and FIDO2 registration into the factor registry. **Planned:** an AAGUID allowlist, and an attestation conveyance policy per tenant. | Until that policy is configured, an AAGUID is a claim, not a proof of the authenticator model. | Relying parties must not base access policy on the AAGUID alone. |
| T10 | Repudiation | A key operation cannot be traced to the user behind a service. | Every authorisation decision is audited. **Planned:** audit records carry the end user's token subject and proof-of-possession thumbprint, as well as the service principal. | — | Keep audit enabled and forward it to an external store. |
| T11 | Denial of service | Auto-rotation retires a key that data still needs, or the scheduler fires twice. | Key versions. **Planned:** older versions stay decrypt-only until they are explicitly destroyed, and the scheduler runs only on the leader. | — | Destroy a key version only after its data has been re-encrypted. |
| T12 | Elevation of privilege | Any local process that can open the USB device node reaches the service over `usb`. | Device-node permissions set by the operating system. **Planned:** session authentication on the `usb` transport. | — | Use udev rules to restrict the device node to the service account. |
| T13 | Information disclosure | A key on a backend that is not tamper-resistant is trusted as if it were hardware-protected. | Backends are chosen per key. **Planned:** key policy carries the backend's tamper class, so that a low-assurance backend cannot satisfy a "hardware" requirement. | — | Match the backend to the assurance each key needs. |

## Out of scope

- The go-xkey client, which has its own model.
- Device firmware and its wire protocol (trusted-firmware).
- The security of cloud KMS providers and HSM vendor firmware.
- Security of the host operating system and physical security.
- The build and release process of the product.
