# go-xkms threat model

go-xkms is the platform's key and certificate service. One service holds:

- a key management service (KMS);
- an ACME certificate authority (RFC 8555) and the PKI around it;
- the hardware sealing strategies (TPM 2.0, PKCS#11, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault);
- a PKCS#11 module;
- WebAuthn, FIDO2 and PIV authentication factors;
- FROST threshold signing.

This threat model describes the product design. The release notes for your version list the controls it contains.

## Security properties the product provides

- **Key custody.** Keys are held by a backend: an HSM, a TPM or a cloud KMS. They are non-exportable wherever the backend allows it.
  - Each key carries its own authorisation policy.
  - That policy is decided by the platform's single authorisation point (go-qrdb), fails closed, and is audited.
- **A hardware-backed CA.**
  - Certificates are issued through ACME.
  - The device-attestation challenges `endorse-01` (TPM endorsement keys) and `enroll-01` (IDevID) issue device certificates. Cluster admission is separate: go-quicraft admits a member by its key, not by its certificate.
- **Hardware sealing for the data barrier.** The go-qrdb root key can be sealed to a TPM, an HSM or a cloud KMS, so that unsealing it needs that hardware.
- **PKCS#11 with lockout.** PIN failures are counted with a compare-and-swap counter. In remote mode, the counter lives in the server.
- **A separate local administration channel.** The ACME administration socket maps the caller's UID and GID to a role, using peer credentials. It is independent of network authorisation.
- **Key versioning and rotation.** Keys can be rotated on request; older versions are kept.
- **FIPS mode.** When it is active, only approved algorithms are used.

## Scope

### Deployment models

- A standalone service (`xkmsd`), reached over the SDK transports with mutual TLS.
- Embedded in a platform service.
- The PKCS#11 module in `memory`, `file` or `remote` mode. `remote` mode talks to `xkmsd`.
- A client that reaches an attached Android phone over the `usb` transport (build tag `usb`).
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
  - a server behind a URL that the service is made to fetch.

### Trust boundaries

1. **Network clients to the service:** mutual TLS over the SDK transports.
2. **A device to the CA:** TPM evidence crosses here during ACME challenges.
3. **A local operator to the administration socket.**
4. **The service to its hardware or cloud backend.**
5. **The service to go-qrdb,** for authorisation decisions and storage.
6. **A client to an attached phone** over the `usb` transport.

### Entry points

- The ACME directory, new-order, challenge and finalize endpoints.
- The KMS operations: key management, sign, verify, encrypt, decrypt.
- The PKCS#11 `C_*` functions.
- Factor registration ceremonies.
- The administration socket and `xkmsctl`.
- The outbound HTTP fetches: ACME challenge validation, issuer certificates (AIA) and CRLs.
- The `usb` transport between a client and an attached phone.

## Threats

| ID | STRIDE | Threat | How the product mitigates it | Residual risk | What the operator must do |
|---|---|---|---|---|---|
| T1 | Spoofing | A device presents forged or replayed TPM evidence in `endorse-01` or `enroll-01`, and the CA issues an identity to a non-genuine device. | `enroll-01` verifies the EK chain to a configured manufacturer root. `endorse-01` is authorised by an external account binding. | Trust in a device rests on the evidence policy. | Configure the manufacturer roots. |
| T2 | Elevation of privilege | The CA issues a certificate outside policy: a field that carries authority downstream (OU, SAN, organisation) chosen by the requester. | A hardware-backed CA with issuance profiles. | Downstream products trust these fields for roles and tenancy. | Use separate issuing CAs or profiles per purpose (nodes, agents, administrators). Review profiles before enabling them. |
| T3 | Elevation of privilege | A tenant uses another tenant's key. | Per-key authorisation policy, decided by the single authorisation point; fail-closed and audited. | — | Bind tenant roles narrowly, and review key policies. |
| T4 | Elevation of privilege | An unintended local user or container reaches the administration socket. | The caller's UID and GID, read from peer credentials, map to a role. | Inside user namespaces, a container's root may map to a host UID. | Set the socket's mode and owner tightly. Do not share the host's PID or user namespace with untrusted containers. Check how UIDs are mapped for containers on the host. |
| T5 | Information disclosure | Backend credentials are read from configuration or the environment. | The credential fields of the backends (PKCS#11 PIN, AWS secret key, Azure client secret, Vault token) take a reference, `credential://<name>`. The service resolves it once at startup, through the credential service of go-qrdb. A literal value or an unknown scheme in such a field stops the startup. | The resolved value is in the memory of the service. | Store the credentials in go-qrdb and name them by reference. Give cloud identities only the permissions they need. |
| T6 | Spoofing, Denial of service | A PKCS#11 PIN is brute-forced, or the lockout is bypassed by restarting the process. | A compare-and-swap lockout counter. In `remote` mode it is held in the server. | A `memory`-mode counter resets on restart. | Use `remote` mode in production. Keep `memory` mode for tests. |
| T7 | Information disclosure | The per-boot sealing mode (`ModeRootKey`) keeps the root key and key-encryption keys in protected memory after one hardware unseal, and they are exposed by a memory disclosure. | Guarded memory. | `ModeRootKey` trades exposure for throughput, by design. | Use `ModePerOperation`, which calls the device for each seal and open, for high-value keys. Disable core dumps and encrypt swap on the service host. |
| T8 | Spoofing | Server-side request forgery: a certificate order or a certificate names an internal address for the service to fetch. | ACME challenge validation and the AIA and CRL fetches check the address after name resolution, on every connection, redirects included. By default they refuse loopback, private, link-local and metadata addresses. | — | Restrict the service's outbound network access. Leave `acme.challenges.allow_private_targets` at `false`. |
| T9 | Spoofing | An authenticator registers without attestation, or with an AAGUID outside policy. | WebAuthn and FIDO2 registration into the factor registry. | An AAGUID is a claim, not a proof of the authenticator model. | Relying parties must not base access policy on the AAGUID alone. |
| T10 | Repudiation | A key operation cannot be traced to the user behind a service. | Every authorisation decision is audited. | — | Keep audit enabled and forward it to an external store. |
| T11 | Denial of service | Rotation retires a key version that data still needs. | Key versions. A rotation keeps the older versions. | — | Destroy a key version only after its data has been re-encrypted. |
| T12 | Elevation of privilege | A local process that can open the USB device node talks to the attached phone. | The session is a Noise XX handshake with the pairing keys; there is no plaintext fallback. Device-node permissions are set by the operating system. | — | Use udev rules to restrict the device node to the account that runs the client. |
| T13 | Elevation of privilege | Code linked into a process that embeds the service calls it as the platform. | The service refuses every call that carries no identity. The platform hosts (`xkmsctl`'s embedded transport, the offline PKCS#11 module and the sign server) bind a system-tenant identity through one constructor, `internal/platformcaller`, and keep an identity already on the call. | `internal/platformcaller` is not a barrier: outside modules cannot import it, and the embedded transport exports no default caller, but `auth.WithIdentity` is exported, so any code in the embedding process can bind a system-tenant identity on a call's context. | Embed the service only in a process whose code you trust as much as the platform. Reach it over an authenticated transport otherwise. |

## Out of scope

- The go-xkey client, which has its own model.
- Device firmware and its wire protocol (trusted-firmware).
- The security of cloud KMS providers and HSM vendor firmware.
- Security of the host operating system and physical security.
- The build and release process of the product.
