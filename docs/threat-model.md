# Threat model: go-xkms

**Layer 3, keys and certificates.** One service holds the KMS, the ACME CA (RFC 8555) and the PKI (handbook 04 line 83). It also owns:

- every hardware seal strategy: `pkg/seal/{tpm2,pkcs11,awskms,gcpkms,azurekv,vault}`;
- the PKCS#11 module;
- the WebAuthn, FIDO2 and PIV factors;
- the FROST signing surface.

go-xkey is its child client. **This repository is public** (IS-19).

**Status:** design-level. Code verification is owed.

## Scope

- **In scope:**
  - `pkg/acme` and `pkg/ca` (`TrustedCA`, wrapped as the `firstboot.CertProvider`);
  - the ACME challenges `endorse-01` (EK issuance) and `enroll-01` (IDevID), handbook 15;
  - the KMS: keys, sign, verify, encrypt, decrypt, per-key authorisation (`keyauthz`/`keypolicy`) and the auto-rotation scheduler;
  - the seal strategies composed into qrdb;
  - the PKCS#11 module: `memory`, `file` and `remote` modes, and the lockout CAS counter;
  - factor registration into qrdb's `FactorRegistry`;
  - the ACME-admin Unix socket with peer-credential RBAC;
  - the SDK transports: the six canonical ones plus `usb`;
  - `pkg/mcptool`;
  - crypto-sealing modes 1 and 2 (handbook 22, design in progress);
  - the release pipeline.
- **Out of scope:**
  - the go-xkey client (its own model);
  - the AVR wire protocol (trusted-firmware).

## Assets

| Asset | Notes |
|---|---|
| K1: CA signing keys (root and issuing) | Every certificate-based identity in the portfolio rests on them: nodes, services, admins, IDevIDs. |
| K2: tenant KMS keys | Sign, encrypt and wrap for every customer. |
| K3: backend credentials | Cloud KMS (AWS, GCP, Azure), Vault tokens, PKCS#11 PINs, TPM auth values. |
| K4: sealed root-key blobs for qrdb's hardware strategies | — |
| K5: PKCS#11 token state | User and SO PINs, lockout counters, objects. |
| K6: factor registrations | WebAuthn credentials, PIV certificates. |
| K7: ACME accounts and orders | Issuance is the admission event (handbook 15). |
| K8: release artifacts | Binaries and checksums. |

## Actors

- **Legitimate:**
  - TP, which enrols devices;
  - quicbaas, which brokers;
  - qrdb, which composes the strategies;
  - local operators on the ACME-admin socket;
  - users with factors;
  - go-xkey clients.
- **Adversaries:**
  - a device that forges or replays TPM evidence;
  - a tenant who reaches another tenant's key;
  - a compromised quicbaas (V1: it imports xkms `pkg` directly);
  - a local unprivileged user on the xkms host;
  - a cloud-account compromise;
  - an attacker who can push a release (IS-14);
  - a malicious MCP server or URL (IS-56).

## Trust boundaries

1. **Network clients to xkms** over the SDK transports (mTLS) and `usb`.
2. **The ACME client (a device) to the CA**: TPM evidence crosses here.
3. **A local operator to the ACME-admin socket** (UID/GID to role). This boundary is deliberately separate from the token PDP (handbook 04).
4. **xkms to its hardware or cloud backend**: PKCS#11, TPM, cloud APIs.
5. **xkms to qrdb** for the authorisation decision and key-material storage.
6. **The release pipeline to consumers.**

## Entry points

- The ACME directory, new-order, challenge and finalize endpoints.
- The KMS operation RPCs.
- The PKCS#11 C_* entry points (`remote` goes to xkmsd).
- Factor registration ceremonies.
- The ACME-admin socket.
- `xkmsctl`, including `bootstrap_dane`.
- The MCP tool client.
- The `usb` transport.

## Threats

| ID | STRIDE | Threat | Existing control (design) | Gap / question | Risk |
|---|---|---|---|---|---|
| KM-1 | S | **`endorse-01` or `enroll-01` accepts forged or replayed TPM evidence**, so the CA issues an IDevID or platform certificate to a non-genuine device. | EK and IAK chain; issuance is the admission event. | The EK manufacturer-CA list, nonce freshness for credential activation, IAK-to-EK binding (TPM2_Certify or ActivateCredential), and refusal of a software TPM outside dev. Issuance is admission, so a flaw here admits a device to the SDN production VLAN (handbook 15:71). | H |
| KM-2 | E | **CA key misuse**: issuing certificates outside policy (wrong EKU or SAN, admin OU, `OU=agents`). | Hardware-backed `TrustedCA`. | Which profile controls the OU and SAN values that downstream layers trust (quicbaas `OU=agents`, quicraft peers, qrdb `AdminCertPool`). A request that can choose its own OU grants roles. | H |
| KM-3 | E | **Cross-tenant key use.** | Per-key `keyauthz`/`keypolicy`, fail-closed and audited; delegated to qrdb. | Inherits go-qrdb DB-1 (V12: `PermissionClient` is embedded-only), so check how xkms calls the PDP on a non-embedded transport. | H |
| KM-4 | E | **The ACME-admin socket** is reached by an unintended UID, for example a container sharing the host's PID or user namespace. | `SO_PEERCRED` UID/GID to role. | Socket file mode and owner; behaviour inside user namespaces (mapped UIDs); whether root in any container maps to the operator role. | M |
| KM-5 | I | **Backend credentials (K3)** read from config or env. | Secret resolver SPI (handbook 10). | `kms://` and `remote-kms://` route through quicbaas. Check that cloud and Vault credentials use resolver references, never literals, and that `WithFailClosed()` is set. | M |
| KM-6 | S/D | **PKCS#11 PIN brute force** in `memory`/`file` mode, or lockout bypass by restarting the process. | CAS lockout counter (remote mode keeps state in xkmsd); optional local seal under the User PIN. | In `file` mode, is the counter persisted before a PIN check returns, so that kill-and-retry gives no extra tries? A `memory`-mode counter resets on restart. | M |
| KM-7 | I | **Mode 2 crypto-sealing** keeps the root key and KEKs in protected memory after one hardware unseal (handbook 22: "trades exposure for scale"). | memguard or go-enclave (software only). | A memory disclosure (core dump, swap, `/proc/pid/mem`, a cold-boot attack) exposes every KEK. The design is still open, so press for: core dumps off, `PR_SET_DUMPABLE=0`, mlock, and a per-request choice of mode 1 for high-value keys. | M (design) |
| KM-8 | T | **Release artifacts replaced.** | — | **IS-14 (high):** `release.yml` does not verify the signed tag and accepts `workflow_dispatch` from any branch. **IS-68:** the ruleset has no signed-commit or code-review requirement and an always-bypass for the Company App. | H |
| KM-9 | S | **SSRF through mcp-go**, GO-2026-6911, reachable from `pkg/mcptool/client.go` and `swagger.go`. | — | **IS-56 (medium):** no upstream fix; whether a released tag carries the path is not stated. | M |
| KM-10 | S | **SPKI-pin copies diverge** from go-truststrap. | — | **V41:** two in-house copies (`pkg/crypto/spki`). A fix in truststrap does not reach them. | M |
| KM-11 | S | **DANE records built ad hoc.** | — | **V42** (waits on decision A10). TLSA built with miekg/dns rather than truststrap `pkg/dane`. | L |
| KM-12 | E | **The AVR backend is still in xkms.** | — | **V25:** `pkg/backend/avr/*` remains after the module require was removed. The trust in the AVR wire protocol: see trusted-firmware TF-1 and TF-3. | M |
| KM-13 | E | **quicbaas bypasses the SDK** (V1: 66 importers of xkms `pkg`). It can call internals that skip the SDK's authorisation hooks. | — | **V1 (high).** | H |
| KM-14 | S | **Factor registration** accepts an authenticator without attestation, or with an AAGUID outside the policy. | WebAuthn/FIDO2. | The AAGUID allowlist (go-xkms #242) is not built, and the AAGUID is copied verbatim from the CSR (handbook 17), so any authenticator can register. Decide the attestation conveyance policy per tenant. | M |
| KM-15 | R | **Key operations not attributable.** | Audit is per decision. | Make sure the operation audit carries the token's subject and DPoP thumbprint, not only the service principal. | L |
| KM-16 | D | **Auto-rotation** retires a key still needed for decryption, or the scheduler fires twice. | Auto-rotation scheduler. | Key versions stay decrypt-only until an explicit destroy; the scheduler is singleton or leader-only. | L |
| KM-17 | I | **The `usb` transport**: any local process with access to the USB device node reaches the service. | — | Device-node permissions; whether `usb` carries authentication or relies on local access. | M |

## Related register and boundary items

- **Register:** IS-14 (high), IS-56, IS-68, IS-26 (a private module is needed to build: `arduino-generic/sdk/go`), IS-48 (squash turns a branch author into a trailer), IS-19.
- **Boundary violations:** V1, V25, V41, V42.

## Recommendations (InfoSec proposes; Software applies)

1. **Fix IS-14 first.** Release only from a verified signed tag on main; remove `workflow_dispatch` from other branches; sign the artifacts and checksums with an xkms-held key (dogfooding), and publish provenance.
2. **Document the attestation policy for `endorse-01` and `enroll-01`.** Cover the EK CA allowlist, the freshness mechanism, refusal of swtpm outside dev, and a negative test for each.
3. **Pin certificate profiles.** The CA sets the OU and SAN values that carry authority (`OU=agents`, admin, peer). A CSR never chooses them.
4. **Persist PKCS#11 lockout state** before returning a PIN result in `file` mode. Refuse `memory` mode outside tests, or label it as test-only.
5. **Mode 2 hardening checklist** in handbook 22 before the design closes: no core dumps, non-dumpable, mlock, and per-key opt-out to mode 1.
6. **Close V41** by moving to go-truststrap `spkipin`, and V42 once A10 is ruled.
7. **Track IS-56** until a fixed mcp-go lands; until then, an allowlist of MCP server URLs in `pkg/mcptool`.

## Code verification owed

- [ ] `pkg/acme` challenge validators for `endorse-01` and `enroll-01`: the nonce, the EK chain and the IAK binding (KM-1).
- [ ] CA profile code: who sets the OU and SAN (KM-2).
- [ ] How the PDP is called on non-embedded transports (KM-3).
- [ ] The ACME-admin socket mode and peer-credential mapping (KM-4).
- [ ] PKCS#11 `file` mode counter persistence ordering (KM-6).
- [ ] `usb` transport authentication (KM-17).

## Basis, method and common threats

### Basis and limits

- **What the models rest on.** They were built from the handbook (`../handbook/software/docs/` 00–23, and mostly 01, 04, 05, 07, 08, 10, 12, 15, 16, 17, 18, 22, 23) and from this repository's register.md. Each statement cites its section and register item (IS-n) or boundary-violation item (V-n, from handbook 18).
- **These models are design-level:** they were built from the design documents, not from a read of the source code. Each ends with a list of code verification still owed.
- **No secret values appear in any model.** Paths, shapes and evidence only.
- **Unconfirmed items stay here.** A threat in a model is a hypothesis until it is verified. Only a confirmed exposure goes into `register.md`, with a severity, an owner and a fix.

### Method

- **Decomposition.** For each model: the assets, the actors, the trust boundaries (handbook 04 §nesting: TP ⊃ quicbaas ⊃ xkms ⊃ qrdb ⊃ quicraft) and the entry points.
- **Threats.** STRIDE per boundary crossing and per entry point. Each threat names its existing control (as the design states it), its gap, and a risk rating.
- **Risk rating.** Impact × likelihood at the project's current stage (alpha, not yet exposed to customers unless stated):
  - **H**: key or tenant-data compromise, or a cross-tenant break, reachable by a realistic actor;
  - **M**: needs an insider, a prior foothold or an unusual configuration, or a lower-impact break;
  - **L**: defence in depth, or hygiene.
- **Recommendations** prefer go-enclave (in-memory material), go-xkms (keys and certificates), go-quicbaas (credentials resolved at use time) and go-trusted-platform (attestation decides who receives what), per `handbook/software/conventions/dogfooding.md`.

### Threats common to every model

These hold for all ten models and are not repeated in each one.

| ID | Threat | Evidence | Risk |
|---|---|---|---|
| C-1 | **Release tampering.** Releases are unsigned and replaceable, and a release tag has been moved once already. A consumer pinned by tag can receive different code. | IS-14 (go-xkms), IS-43 (go-qrdb) | H |
| C-2 | **Unsigned history on main.** The signatures rule was removed from the P1 rulesets, and one ruleset requires no signed commits. A forged or unsigned commit is not stopped at merge. | IS-44, IS-68 | M |
| C-3 | **Review gate not enforced.** A required check that the ruleset does not require can be bypassed by merge. | IS-65 (go-enclave). Check every P1 ruleset the same way. | M |
| C-4 | **Rewritten or hidden history still served.** Old lineages, blobs included, are still fetchable by SHA from GitHub, and fold refs sit outside the branch view. Secrets removed by a rewrite remain public. | IS-16, IS-61, IS-19 | M |
| C-5 | **CI host trust.** Host-local caches and shared builders written by PR jobs and read by main, and build entitlements on the host. | IS-60, IS-24 | M |
| C-6 | **Agentic SDLC injection.** Lane briefs and self-check lists can quote text from fork PRs and review titles, so a crafted title becomes an instruction to a coding agent. | N-7 and its addendum (report.md, relayed to Software) | M |
| C-7 | **Dependency vulnerabilities and private modules.** Known-vulnerable modules, and builds that need private modules (reproducibility and exposure). | IS-56 (mcp-go SSRF), IS-26 | M |
| C-8 | **Duplicated security primitives.** Parallel transports, storage engines, locked memory and SPKI-pin copies outside their owning project mean a fix in the owner does not reach the copy. | V23, V27, V31, V33, V41 (handbook 18) | M |
| C-9 | **FIPS posture drift.** FIPS is activated at runtime (handbook 04 FIPS ruling 1), so a non-FIPS curve or KDF can be selected silently when activation is missing. | handbook 04 rulings 1–8 | L |
