# go-xkms roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-10-18

## Mission

Hardware crypto, auth factors, KMS, CA, ACME and TPM policies as services on go-qrdb, with every go-qrdb service re-exported through `sdk/go`.
Scope and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Milestones

- [Dev complete](../../milestone/1) — RC — due 2027-01-26
- [Enrolment end to end](../../milestone/4) — release — due 2027-01-26
- [Dogfood](../../milestone/6) — release — due 2027-01-15
- [Transport parity](../../milestone/5) — release — due 2027-03-03

## Complete

- **attestation-evidence** — RFC 9334 evidence primitives in `sdk/go/evidence` — [v0.47.0-alpha](../../releases/tag/v0.47.0-alpha) — done
- **attested-caller-gate** — `pkg/attestation/peergate` behind go-qrdb's peer-attestation gate — [#1596](../../issues/1596) — done
- **attested-peer** — quote-to-verdict peer attestation behind go-qrdb's attested-caller gate — [v0.9.4-alpha](../../releases/tag/v0.9.4-alpha) — done
- **audit-log** — xkms product audit events into go-qrdb's audit logger — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **auth-factors** — hardware factor adapters behind go-qrdb's `Factor` interface — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **authz-admin-grants** — module permissions granted per role with declared duties — [#1609](../../issues/1609) — done
- **authz-admin-perms-field** — ACME admin decisions from go-qrdb's authorizer, not token claims — [#1609](../../issues/1609) — done
- **authz-admin-routes** — each ACME admin route under its own permission — [#1609](../../issues/1609) — done
- **authz-cert-ou-roles** — subject OU read as the tenant, roles from go-qrdb bindings — [#1609](../../issues/1609) — done
- **authz-cli-roles** — xkmsctl on go-qrdb's role names — [#1609](../../issues/1609) — done
- **authz-loopback-admin** — loopback identity by go-qrdb role ID — [#1609](../../issues/1609) — done
- **authz-method-tables** — method permissions declared on the proto and module seams — [#1609](../../issues/1609) — done
- **authz-owner-grant** — the redundant Owner grant removed — [#1609](../../issues/1609) — done
- **authz-platform-scope** — system-tenant checks by go-qrdb's system-tenant rule — [#1609](../../issues/1609) — done
- **authz-rest-role-ctx** — unused role context helpers removed — [#1609](../../issues/1609) — done
- **authz-role-id** — role lookup by go-qrdb role ID and name — [#1609](../../issues/1609) — done
- **authz-role-reconcile** — built-in roles reconciled by go-qrdb — [#1609](../../issues/1609) — done
- **authz-tenant-bind** — target tenant from go-qrdb's tenant rules — [#1609](../../issues/1609) — done
- **authz-claim-roles** — roles from go-qrdb, not IdP or token claims — [#2605](../../issues/2605) — done
- **authz-holds-role** — role membership from go-qrdb — [#2606](../../issues/2606) — done
- **authz-mtls-tenant** — xkmsd mTLS tenant by `qrdbsdk.TenantFromClientCert` — [#2086](../../issues/2086) — done
- **authz-object-owner** — object tenancy and ownership on go-qrdb's rules — [#2607](../../issues/2607) — done
- **authz-peercred-admission** — unix-socket peer admission through go-qrdb — [#2608](../../issues/2608) — done
- **authz-shared-password** — shared-password override as a go-qrdb permission — [#2611](../../issues/2611) — done
- **authz-token-perms** — permissions dropped from ACME admin token claims — [#2292](../../issues/2292) — done
- **authz-ui-matrix** — UI permissions from a go-qrdb listing resolved for the caller — [#2614](../../issues/2614) — done
- **certificate-authority** — `TrustedCA` root pool, AIA import, DANE TLSA and issuance profiles — [#1490](../../issues/1490) — done
- **crypto-backends** — one `Backend` contract with every implementation behind `WITH_*` toggles — [#1565](../../issues/1565) — done
- **datastore** — every subsystem on the deployment's one go-qrdb datastore — [#1397](../../issues/1397) — done
- **authz-tenant-cross** — tenant CRUD under go-qrdb's cross-tenant permissions — [#1557](../../issues/1557) — done
- **backend-credentials** — backend secrets under `credentials.seal_strategy` and `credential://` resolution — [#1450](../../issues/1450), [#1464](../../issues/1464), [#1465](../../issues/1465) — done; open: the one store's key wrapped in hardware and the platform store removed, [#2412](../../issues/2412), [docs/plans/2412.md](docs/plans/2412.md)
- **backend-registry** — the external backend registration hook — [v0.52.0-alpha](../../releases/tag/v0.52.0-alpha) — done
- **clustering** — embedded go-qrdb clustered node behind the `raft` tag — [#1393](../../issues/1393) — done
- **continuous-attestation** — scheduled and on-demand re-attestation of enrolled devices with a published verdict — [#2088](../../issues/2088) — done
- **device-registry** — paired-device registry, tenant-scoped with go-xkms the verifier in backend mode — [#2093](../../issues/2093) — done
- **device-security-event-evidence** — a device's tamper-response record reaches go-xkms as RFC 9334 Evidence — [#1817](../../issues/1817) — done
- **device-share-policy** — device sharing under the `device:*` permissions of tenant Admin and Owner — [#2617](../../issues/2617) — done
- **dice-device-identity** — alias claims in the one measurements (273) shape, matched against the registered reference; the root type (hardware or software UDS, from DiceTcbInfo) in the evidence, the attestation `Result` and device-attest-01; the `dice-idevid` profile — [#2618](../../issues/2618) — done
- **dice-tcbinfo-seam** — the `DiceTcbInfo` root-type `vendorInfo` bytes trusted-firmware emits (owner ruling 76, CA m508) — [v0.56.0-alpha](../../releases/tag/v0.56.0-alpha) — done
- **endorsement-approval-hook** — a host is asked before and told after an endorsement approval — [#3645](../../issues/3645), [docs/plans/3645.md](docs/plans/3645.md) — done
- **escrow** — KMIP and xkms-federation key escrow — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **fido2-ctap2** — the stack's single FIDO2 CTAP2 client — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **frost-threshold-signing** — RFC 9591 FROST threshold signing under `-tags frost` — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **host-embedding** — the `xkms` ServiceModule mounted in a go-qrdb-embedding host — [v0.41.0-alpha](../../releases/tag/v0.41.0-alpha) — done
- **init-ceremony** — `xkmsd init` single-administrator bootstrap — [#1498](../../issues/1498) — done
- **key-management** — key lifecycle, rotation, versions and operations on every transport — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **key-policy-and-crypto** — key-management, key-policy, key-safety and crypto-utility RPCs in `xkms.v1` for go-quicbaas (DEK is go-qrdb's `DEKClient`) — [#1733](../../issues/1733) — done
- **key-version-cas** — `rotateKey` writes the version record as a compare-and-swap, and no cleanup deletes a version recorded elsewhere — [#2218](../../issues/2218) — done
- **kms-caller-identity** — every KMS call takes its tenant from the ctx identity — [#2415](../../issues/2415) — done
- **kms-key-metadata** — persisted key metadata, deletion protection and usage counters — [#2421](../../issues/2421) — done
- **kms-key-state** — persisted key state with a deletion window and purge — [#2416](../../issues/2416) — done
- **kms-max-keys** — key create, import and copy reserve go-qrdb `MaxKeys` quota — [#2424](../../issues/2424) — done
- **luks** — FIPS-aware LUKS volume lifecycle with TPM 2.0 passphrase sealing — [#1479](../../issues/1479) — done
- **multi-tenancy** — per-tenant isolation and tenant-scoped keys — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **observability** — Prometheus instrumentation — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **oidc-credentials** — server-side OIDC credentials kept fresh by a leader-elected scheduler — [v0.48.0-alpha](../../releases/tag/v0.48.0-alpha) — done
- **password-vault** — stored password credentials and their access modes — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **pin-management** — the PIN service and its TPM 2.0 backend — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **pin-management** — one PIN generator beside the password generator, exported in `sdk/go`, for go-xkey's setup wizard — [#3597](../../issues/3597) — done
- **piv-smartcard** — PIV slot operations as a factor and a CLI/SDK verb — [#1147](../../issues/1147), [#1519](../../issues/1519) — done
- **pkcs11-backend** — xkms as a PKCS#11 client under `-tags pkcs11` — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **pkcs11-provider-module** — the `pkcs11-module` Cryptoki provider — [#1564](../../issues/1564) — done
- **platform-pcr-selection** — the board's boot PCRs for the platform policy, `TPMConfig.PlatformPCRs` (default 7 and 11) — [#1551](../../issues/1551) — done
- **platform-secrets** — platform secret storage and resolution — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done; open: the one secrets service through the SDK and `xkmsctl secret`, [#2413](../../issues/2413), [docs/plans/2413.md](docs/plans/2413.md)
- **post-quantum** — ML-KEM and ML-DSA key generation and use — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **rbac** — the `auth.Authorizer` seam and xkms permission vocabulary — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **release-engineering** — two-step `-alpha` releases with lockstep tags and the API growth gate — [#1486](../../issues/1486), [#1535](../../issues/1535), [#1107](../../issues/1107), [#1499](../../issues/1499) — done
- **release-signing-key** — the tenant release signing key as default signer of images and CoRIM reference values, with per-repository key naming for go-quicbaas (owner ruling 134) — [#2190](../../issues/2190) — done
- **sealing-and-barrier** — hardware and cloud seal strategies for go-qrdb's barrier — [#85](../../issues/85), [#1478](../../issues/1478) — done
- **sign-server** — node-local sign-only server on an SO_PEERCRED unix socket — [v0.48.0-alpha](../../releases/tag/v0.48.0-alpha) — done
- **signing** — SDK `Sign`/`Verify` with persisted per-blob checksums — [#1494](../../issues/1494) — done
- **ssh-agent-sessions** — xkms-held keys over an ephemeral SSH agent socket — [#106](../../issues/106) — done
- **ssh-keys** — SSH keys, host-key pins and authorized_keys entries on every transport — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **ssh-sessions** — outbound SSH console, `Run`, upload and profiles — [#1500](../../issues/1500) — done
- **symmetric-aead** — AEAD and block modes with the safety tracker under FIPS — [#1564](../../issues/1564) — done
- **tpm2** — EK/SRK lifecycle, IDevID/LDevID issuance, PCR policy and sealed objects — [#1518](../../issues/1518), [#1489](../../issues/1489) — done
- **trust-bootstrap** — the single DANE / Noise / SPKI / Direct / Auto dispatch library — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **user-onboarding** — activation invitations redeemed through WebAuthn or PIV — [#1346](../../issues/1346) — done
- **web-console** — the Svelte console at `/ui/` and the `xkms-console` shell — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **webauthn** — the stack's single WebAuthn relying party — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **xkmsd-configuration** — daemon configuration from defaults, file, environment and flags — [#192](../../issues/192) — done
- **agent-automation** — PIN and touch automation for headless agents and CI — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **autofill** — browser-extension credential and TOTP autofill — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **ble** — the BLE transport for the phone-as-HSM pairing protocol — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **browser-trust-injection** — trust-store CA injection into Chrome- and Firefox-family browsers — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **device** — client-side agent enrollment and QR-code pairing — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **fido2** — the `xkey fido2` daemon, its IPC verbs and the GUI device host — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **gui** — the Wails desktop GUI — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **headless-webauthn** — programmatic WebAuthn ceremonies — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **xkey-luks** — the fail-closed LUKS2 lock gate shared by CLI and GUI — [#1479](../../issues/1479) — done
- **oath** — TOTP/HOTP credentials, QR scanning and barrier-backed storage — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **oidc** — OIDC relying-party login and the barrier-backed session token store — [#56](../../issues/56) — done
- **password** — static passwords, folders, autofill metadata and session access modes — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **phone-hsm** — the phone-as-HSM backend and its pairing protocol — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **piv** — the `xkey piv` CLI and GUI — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **pkcs11** — GUI token management, `PKCS11Transport` and `--backend pkcs11` — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **pkcs11-manager** — the PKCS#11 module/token manager and per-slot registry sync — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **platform-trust** — trust bootstrap, classified truststore and SPKI-pinned platform CA import — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **seal** — go-qrdb's barrier with TPM-policy auto-unseal and the sealed-blob store — [#721](../../issues/721) — done
- **secret-service** — the `org.freedesktop.secrets` D-Bus daemon — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **setup-wizard** — first-run personal and enterprise setup and SO provisioning — [#484](../../issues/484) — done
- **ssh** — SSH keys, profiles, host keys, connect/console and the GUI SSH services — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **tenant-subject-ou** — the tenant as subject OU on every issued certificate — [#1609](../../issues/1609) — done
- **usb** — the virtual USB CCID smartcard and portable USB disk images — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **virtual-authenticator** — the virtual FIDO2/CTAP2 authenticator over Linux UHID — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **authz-trust-write** — DANE TLSA publication and AIA issuer import are gated by their own trust permissions — [#1726](../../issues/1726) — done
- **ca-ak-enrollment-only** — an attestation key certificate is issued only by device enrollment — [#3140](../../issues/3140) — done
- **tls-peer-profile** — one built-in certificate profile for a peer that serves and dials mutual TLS — [#3273](../../issues/3273) — done
- **dice-claims-set-v2** — the version 2 DICE claims set is accepted beside version 1 — [#2569](../../issues/2569) — done
- **dice-verification** — one DICE attestation verifier for the whole server — [#2448](../../issues/2448) — done
- **fleet-agent-claim** — the fleet agent claim is stamped only by the issuing call, never from a CSR — [#1738](../../issues/1738) — done
- **module-host-cert-user-store** — PIV login in an embedding host resolves users on the node's User service — [#3591](../../issues/3591) — done
- **optee-sealed-blob** — the sealed blob format of the OP-TEE trusted application — [docs/optee-sealed-blob/](docs/optee-sealed-blob/) — done
- **sdk-consumer-exports** — consumers depend on `sdk/go` alone — [#2311](../../issues/2311) — done
- **tenant-aware-login** — a passkey login runs on one tenant's relying party and stays in that tenant — [#2319](../../issues/2319) — done
- **trust-domain-grammar** — the tenant is the SPIFFE trust domain — [docs/workload-identity/](docs/workload-identity/) — done
- **trust-roots** — one purpose-classified root store on a qrdb DAO — [#2185](../../issues/2185) — done
- **trust-root-list-sync** — the trust roots of one purpose are replaced from a signed list, never by an older one — [#2830](../../issues/2830) — done
- **vtpm-ek-issuance** — a vTPM EK certificate only on a fresh, affirming host result and a passed residency challenge — [#2889](../../issues/2889) — done
- **acme** — the `xkey acme` namespace (account, enroll, endorse, renew, revoke) over `pkg/acme/client` through `sdk/go` — [#2085](../../issues/2085) — done
- **phone-verify-user** — a fresh, per-use user verification by the paired phone before the authenticator mints a token — [#1764](../../issues/1764) — done
- **xkeysigner** — `crypto.Signer` over IPC to the GUI's PIV slot — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done

## Now

- **confidential-vm-provider** — go-enclave's confidential-VM Attester (SEV-SNP and TDX over configfs-tsm) and SEV-SNP derived-key KeyProtector as `pkg/enclaveprovider/confidentialvm`, moved with history; open: the hardware round trip on an SNP guest — [#2380](../../issues/2380), ruling 1234 — open
- **attestation-verifier** — event-log replay against signed CoRIM reference values, and the store and appraisal verbs on every transport, are done; the verify, reference-register and host-appraisal verbs are open — [#1660](../../issues/1660), [docs/plans/2625.md](docs/plans/2625.md) — open
- **boot-evidence** — boot event log replayed into firmware- and boot-layer claims per stage — [#3212](../../issues/3212) — open
- **ima-evidence** — Linux IMA measurement list appraised as os-layer evidence against reference values — [#3213](../../issues/3213) — open
- **acme-issuance** — `sdk/go` `AssemblePossessionCSR` for device-attest-01 finalize — [trusted-firmware #28](../../../trusted-firmware/issues/28), [SPEC](docs/SPEC.md#features) — done; the server refuses any measurements (273) shape but the ruled one and matches its 32 bytes against the registered reference

## Next

- **vtpm-instances** — The vTPM Manager runs named instances beside tenant vTPMs, in server or QEMU control mode. — [#2888](../../issues/2888) — open (owner ruling 1968)
- **backend-pin-strategy** — xkmsd resolves its backend PIN under a named strategy — [#2262](../../issues/2262) — blocked: the go-qrdb unseal request does not carry the backend PIN
- **cli-protocol-matrix** — every `xkmsctl` command family runs over every SDK transport — [#2321](../../issues/2321) — open
- **imx-edgelock** — a key backend on the i.MX 95 EdgeLock Enclave — [#2227](../../issues/2227) — open
- **tenant-status** — tenant status is go-qrdb's tenant field — [#2624](../../issues/2624) — open
- **dispersal-key-provider** — the dispersal engine's manifest key in a hardware backend, object keys wrapped under it, crypto-shredding by destroying it — [#2831](../../issues/2831) — open
- **node-backup-restore** — back up and restore the whole data directory of a single xkmsd — [#3660](../../issues/3660) — blocked: [go-qrdb #1777](../../../go-qrdb/issues/1777)
- **agent** — network agent enrollment, revocation checking and removal — [go-xkey #103](../../../go-xkey/issues/103) — open
- **phone** — the phone FIDO2 key backend and its transports; BLE and the TCP relay are done — [go-xkey #102](../../../go-xkey/issues/102) — open
- **device-policy-source** — xkey applies the stricter of its SO-sealed and the go-xkms device policy — [#2628](../../issues/2628) — open
- **vtpm-state-package** — Export, backup and migration packages hold the state ciphertext, the state key wrapped to an appraised destination or a tenant backup key, the generation and a signature, in a canonical encoding. — [#2890](../../issues/2890) — open (owner ruling 1968)
- **virtual-tpm-appraisal** — The vTPM layer is appraised in the order of design §3.1 item 9, with the binding quote. — [#2891](../../issues/2891) — open (owner ruling 1968)
- **confidential-vm-appraisal** — SNP reports, SVSM vTPM service attestation (manifest versions 0 and 1), the report-bound register and TDX quotes with RTMR and CCEL replay are appraised against reference values and TCB floors, giving boundary and register classes. — [#2892](../../issues/2892) — open (owner ruling 1968)
- **acme-issuance** — admin listeners, goodkey/zlint finalize, CT precertificates — [#795](../../issues/795), [#796](../../issues/796), [#797](../../issues/797), [#798](../../issues/798) — done
- **acme-issuance** — `tls-alpn-01`, the address ranges the server may call, the answers and ends of an order, `replaces` in the client, the renewal service, one client in `sdk/go`, the admin window's pages — [#1667](../../issues/1667), [#4133](../../issues/4133), [#4134](../../issues/4134), [docs/plans/1667.md](docs/plans/1667.md) — open
- **image-signing** — DSSE/in-toto image signatures as OCI referrers with `VerifyImage` — [#2620](../../issues/2620) — open
- **transparency-log** — CA transparency log on go-qrdb's verifiable-log type — [#1601](../../issues/1601) — open
- **qrdb-crypto-provider-seam** — go-xkms's hardware signer and key providers passed into the embedded go-qrdb node's crypto provider seams (owner ruling 131) — [SPEC](docs/SPEC.md#features) — blocked: go-qrdb item 144 (`sdk/go` names for the DEK and key-wrap providers)
- **workload-identity** — tenant as SPIFFE trust domain, SVIDs through ACME — [#2626](../../issues/2626) — blocked: [go-qrdb #3293](../../../go-qrdb/issues/3293) (its plain tenant create path)
- **ota-image-keys** — one OTA image-signing key per trusted-firmware board id — [#2623](../../issues/2623) — blocked: go-quicbaas re-exports the service and trusted-firmware's OTA uses it
- **kms-dek-lifecycle** — named per-tenant DEKs under a KEK: create, rotate, rewrap, destroy — [#2622](../../issues/2622) — open
- **kms-embedded-stores** — `NewEmbeddedService` wires key-version, key-policy stores and audit logger — [#2423](../../issues/2423) — open
- **kms-rotation-scheduler** — keys with `AutoRotate` rotated when due by a host tick, once across nodes — [#2417](../../issues/2417) — open
- **kms-rotate-on-limit** — crossing a usage-limit threshold marks the key due for the next rotation tick — [#2420](../../issues/2420) — open
- **kms-dek-rewrap-job** — resumable job rewraps every named DEK under the current KEK version — [#2422](../../issues/2422) — open
- **http3-listener-switch** — `rest.http3: false` keeps the REST port TCP only, no UDP socket or `Alt-Svc` — [#2653](../../issues/2653) — open
- **device-policy-document** — a tenant's device-share policy stored, signed and served to its hosts — [#3214](../../issues/3214) — open
- **backend-registry** — `xkmsd` builds every backend from the registry, with no closed configuration — [#3492](../../issues/3492) — open
- **acme-issuance** — one ACME client library, `pkg/acme/client`, behind two front ends: xkey `acme` and `cmd/acme-client` (GUI under the window's tag, `gui` today and `desktop` under `client-desktop-app`; headless without it) — [#3966](../../issues/3966), [#4088](../../issues/4088) — open
- **authz-device-onboarding** — onboarding as users:invite and device-onboarding permissions — [#2091](../../issues/2091) — open
- **authz-peercred-roles** — peer-credential roles by go-qrdb role ID — [#2609](../../issues/2609) — open
- **authz-permission-vocabulary** — go-qrdb's permission constants, xkms-only ones registered — [#2610](../../issues/2610) — open
- **authz-tenant-iam** — cross-tenant user and role administration — [#2612](../../issues/2612) — open
- **authz-tenant-ou** — the tenant as subject OU on every issuance path — [#2613](../../issues/2613) — open
- **attestation-results** — per-layer attestation results with a trust vector and a class and proof per claim — [#2820](../../issues/2820) — open
- **ca-host-exports** — `sdk/go` exports `ErrTCGEKCertUntrusted` and `TCGConfig` beside the CA names it has; consumer go-quicbaas — [#3548](../../issues/3548), [docs/plans/3548.md](docs/plans/3548.md) — open
- **crypto-agility** — every cryptographic choice an identified, policy-limited parameter with a default — [#3211](../../issues/3211), [docs/crypto-agility/](docs/crypto-agility/) — open
- **hardware-root-endorsement** — endorse a device's attestation key on evidence from its hardware root of trust, by a registered format — [#3491](../../issues/3491), [docs/hardware-root-endorsement/](docs/hardware-root-endorsement/) — open
- **device-configuration** — pre-defined device configurations downloaded over enroll-01 — [#2615](../../issues/2615), [docs/plans/2615.md](docs/plans/2615.md) — open
- **device-endorsement** — endorse-01 by an admin's QR-code approval, TOFU for bootstrapped nodes — [#2616](../../issues/2616), [docs/plans/2616.md](docs/plans/2616.md) — open
- **backend-conformance** — one exported conformance suite for every key backend, live clouds on a schedule — [#3494](../../issues/3494) — open
- **state-key-provider** — OpenTofu state encryption with a key that stays in go-xkms — [#3079](../../issues/3079) — open
- **tpm-policies** — named TPM-authorized policies shared by keys and sealed objects, branches updated only from signed CoRIMs — [#2184](../../issues/2184) — open
- **verifier-appraisal-seam** — the go-quicbaas appraisal code and reference-values store moved into go-xkms `pkg/attestation` with history, re-exported by go-quicbaas — [#2625](../../issues/2625) — open
- **validating-resolver** — one DNSSEC-validating resolver from the root, with no cache, with named keys and a validation policy per name, for the domain proof, DNS-01, CAA, DANE and plugin egress; built in go-truststrap and re-exported here — [#3595](../../issues/3595), [docs/plans/3595.md](docs/plans/3595.md) — blocked: go-truststrap's resolver (go-truststrap#142)

## Later

- **single-node-install** — one xkmsd on one Linux host from the release assets, sealed again and unsealed after a restart — [#3659](../../issues/3659) — open
- **data-directory-upgrade** — an alpha opens the data directory of the release before it — [#3661](../../issues/3661) — blocked: owner decision on `public-surface-stability`
- **unified-login** — one go-qrdb login ceremony for every sign-in method, one session issuer per node, one credential assurance policy — [#3463](../../issues/3463) — open
- **android-signing** — sign an APK and an App Bundle with a key held in go-xkms, through the PKCS#11 module — [#3662](../../issues/3662) — open
- **sbom** — signed CycloneDX SBOM per released artifact; licence check on every PR against `docs/licence-allowlist` (owner rulings 2121, 2122) — [#3608](../../issues/3608) — planned
- **docs-match-main** — the SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today — [#3658](../../issues/3658) — planned
- **second-factor** — the second factor for the stack: TOTP and recovery codes checked by go-xkms after the first proof, one `pkg/oath` moved from go-xkey, a per-tenant setting `off`, `optional` or `required` in the assurance policy — [#3543](../../issues/3543) — blocked: `unified-login`, go-qrdb #2760 (`second-factor-ceremony`)
- **console-sign-in-proofs** — `@go-xkms/svelte-auth` as the passkey and PIV proofs on top of go-qrdb's sign-in package; its browser-storage token store goes; released as a signed artifact (company ruling 2229) — [#4053](../../issues/4053) — blocked: go-qrdb `browser-sign-in`, `unified-login`
- **typescript-sdk-composition** — `@go-xkms/sdk` uses `@qrdb/sdk`, passes its clients on and models nothing again; consumer go-quicbaas — [#4054](../../issues/4054) — open
- **client-desktop-app** — the desktop app of `xkmsctl`: the program moves here from xkms-console, with its own frame on the console's released screens, one bridge call and a local engine in process; in a build only under the tag `desktop` (`gui` is renamed), released for Linux beside the plain command line; the loopback engine and its bearer token go — [#4055](../../issues/4055), [docs/plans/4055.md](docs/plans/4055.md) — open; the bridge waits on go-qrdb `sdk-raw-request`, the local engine on `embedded-client`
- **web-console-switch** — `xkmsd`'s web console is in a build only under the tag `webui`; `noui` and the setting `ui.enabled` go; both builds are released — [#4073](../../issues/4073) — open
- **console-bundle-embed** — a `webui` build embeds the released console bundle, pulled by digest and verified against one pin file — [#3588](../../issues/3588) — blocked: xkms-console `console-package`
- **host-node** — one `sdk/go` entry point starts a go-qrdb node with go-xkms at every seam, for xkmsd and for every host; consumer go-quicbaas `composition` — [#3547](../../issues/3547), [docs/plans/3547.md](docs/plans/3547.md) — open
- **embedded-client** — one embedded client carries every key backend, one datastore, the permission check, the trust roots, TPM policies, SSH and the CA (company ruling 2235); consumer go-xkey — [#4059](../../issues/4059), [docs/plans/4059.md](docs/plans/4059.md) — open; its first two slices wait on nothing, the client waits on go-qrdb `module-embedded-derivation`, its init step on `host-node` and `seed-signing`
- **sdk-client-value** — the `sdk/go` client is a value; no process-wide service and no global call; consumers go-xkey, go-quicbaas, go-trusted-platform — [#4060](../../issues/4060) — open
- **tpm-one-lock** — one lock for the TPM, inside the TPM object; consumer go-xkey — [#4061](../../issues/4061) — open
- **product-configuration** — go-xkms's keys declared once in go-qrdb's one registry, a go-qrdb key under go-qrdb's name, cluster keys in go-qrdb's store, xkmsd and the tools on go-qrdb's loader; takes go-qrdb `stored-configuration`; consumer go-quicbaas `product-configuration` — [#3605](../../issues/3605), [docs/plans/3605.md](docs/plans/3605.md) — blocked: go-qrdb `stored-configuration` (go-qrdb #2813)
- **pin-management** — the number of wrong PINs admitted before a lock is go-qrdb's `pin.max_attempts`, for every PIN go-xkms checks — [#4211](../../issues/4211) — blocked: [go-qrdb #3285](../../../go-qrdb/issues/3285)
- **ca-ek-anchors** — the CA's EK chain check reads its trust anchors from the trust store on every check; consumer go-quicbaas — [#3549](../../issues/3549), [docs/plans/3549.md](docs/plans/3549.md) — open
- **measurement-register** — one register interface with four backends (`tpm`, `svsm-vtpm`, `report-bound`, `tdx-rtmr`), each naming its boundary; go-quicbaas's launch path drives it — [#3797](../../issues/3797), [docs/plans/3797.md](docs/plans/3797.md) — open
- **ca** — standalone xkey CA, local or remote-only; the local CA is a user CA and keeps no transparency log — [go-xkey #120](../../../go-xkey/issues/120) — open
- **pkcs11-key-protector** — go-enclave's sealing keys under a secure element or an HSM, with a pure-Go PKCS#11 loader and `providertest` run in full on SoftHSM — [#4157](../../issues/4157) — open
- **enrollment-ek-required** — the inherited go-qrdb setting that enroll-01 and endorse-01 require a TPM EK — [SPEC](docs/SPEC.md#features) — open
- **password-vault-usb** — the five per-user vault verbs over the USB transport to the paired phone's `pkg/staticpw` vault, called by the xkey CLI over `usb://`, consumed by xkey-android #15 and #55 — [SPEC](docs/SPEC.md#features) — open
- **pairingproto-usb-export** — `sdk/go/pairingproto` re-exports the raw USB accessory transport behind the `usb` tag — open
- **dpop-signer** — DPoP proofs signed through a hardware-capable signer interface — open
- **authz-xkey-uid0** — xkey audit access by `audit:read` — [Dev complete](../../milestone/1) — open
- **xkey-sdk-only** — xkey on `sdk/go` only, every feature kept in both modes and nothing removed: standalone on the embedded transport, against a server on the remote transport. 176 xkey `.go` files, all `_test.go`, import 34 root `pkg/` packages, most `pkg/pairingproto` (70), `pkg/attestation/truststore` (35), `pkg/trust/bootstrap` (31), `pkg/oidc` (27) and `pkg/fido2/authenticator` (24). One PR per package set, in order: pairing and trust (`pairingproto`, `trust/bootstrap`, `attestation/*`), FIDO2 (`fido2/*`), OIDC (`oidc/*`), storage and keys (`storage`, `types`, `xkms`, `backend/software`, `auth`, `autofill`), CA and API (`ca/*`, `certstore`, `crypto/spki`, `api/*`), TPM (`tpm2/*`, `localtpm`), test helpers (`testutil/*`, `testing/enclavetest`) — [Dev complete](../../milestone/1) — open
- **xkey-ci-coverage** — Nested Module Tests runs xkey with `-cover` against its `COVERAGE_THRESHOLD` of 90; today no CI workflow measures xkey coverage, and the root `make coverage` gate cannot reach the nested module — [Dev complete](../../milestone/1) — open
- **xkey-sdk-only** — after RC, xkey moves to its own repository, pinned on a released go-xkms; xkey-android is already separate — [SPEC](docs/SPEC.md#features) — blocked: after RC
- **seed-signing** — sign the first-boot seed and supply the verification go-qrdb's seed seam calls; `xkmsd init` writes and signs a local seed where none is supplied — [SPEC](docs/SPEC.md#features) — open
- **public-surface-stability** — every public surface listed with its version and guarded against incompatible change from the release-candidate freeze — [SPEC](docs/SPEC.md#features) — open
- **attested-key-release** — release a tenant key or secret to a remote caller only against appraised evidence — [docs/attested-key-release/](docs/attested-key-release/) — open
- **attested-workload-identity** — issue a workload's short-lived SVID only on affirming evidence — [docs/attested-workload-identity/](docs/attested-workload-identity/), [docs/plans/3060.md](docs/plans/3060.md) — open; the condition waits on `identity-standing` and `verifier-appraisal-seam`
- **kubernetes-pki** — certificate profiles for a tenant's Kubernetes cluster — [docs/kubernetes-pki/](docs/kubernetes-pki/) — open
- **kubernetes-token-signer** — the external service-account signer over a tenant key held in go-xkms — [docs/kubernetes-token-signer/](docs/kubernetes-token-signer/) — open
- **kubernetes-kms-plugin** — KMS v2 plugin that encrypts Kubernetes data at rest with a tenant key — [docs/kubernetes-kms-plugin/](docs/kubernetes-kms-plugin/) — open
- **kubernetes-pod-certificates** — sign Kubernetes pod certificates as the unit's x509-SVID — [docs/kubernetes-pod-certificates/](docs/kubernetes-pod-certificates/) — open
- **attested-cluster-join** — issue a clustered node's certificate and unseal its barrier only on appraised evidence — [#3059](../../issues/3059), [docs/attested-cluster-join/](docs/attested-cluster-join/) — open
- **luks-key-release** — open a LUKS2 volume with a keyslot credential released on evidence; accept the integrity modes go-luks2 offers ([#4064](../../issues/4064)) — [docs/luks-key-release/](docs/luks-key-release/) — open
- **image-key-wrap** — the ocicrypt key-provider wrap and release of image layer keys under a tenant image key — [docs/image-key-wrap/](docs/image-key-wrap/) — open
- **ca-continuity** — a re-created deployment keeps a CA chain its earlier clients trust — [SPEC](docs/SPEC.md#features) — open
- **inspection-authority** — a tenant's inspection authority; one-hour signing certificates to attested callers, limited by name — [#3791](../../issues/3791), [docs/plans/3791.md](docs/plans/3791.md) — open
- **service-principals** — the built-in name `xkms` on a role that is data, created by the install step from the release's signed declaration, in a locally signed seed where `xkmsd init` is supplied none; no grant in code — [#3796](../../issues/3796), [docs/plans/3796.md](docs/plans/3796.md) — open
- **se051** — key backend on the NXP EdgeLock SE051 secure element over I2C — [#2228](../../issues/2228) — blocked: `backend-conformance` (#3494)
- **secrets-backends** — AWS, GCP and Azure secret-manager backends for go-qrdb's credential store with envelope custody — [#3493](../../issues/3493) — open
- **pq-capability-matrix** — every backend declares its post-quantum key shapes, probed — [#3507](../../issues/3507) — open
- **pq-key-surface** — ML-DSA and ML-KEM keys on every transport and the CLI, with a persisted ML-KEM tracker — [#3508](../../issues/3508) — open
- **pq-signer** — one signer for ML-DSA keys from any backend, for hybrid pairs and for composites, the two keys in two backends if need be — [#3509](../../issues/3509) — open
- **pq-x509** — ML-DSA certificates on the single issuance path, related certificates (RFC 9763), alternative signatures verified only; composite issuance is [#3946](../../issues/3946) — [#3510](../../issues/3510) — open
- **pq-tls-auth** — channel authentication by class: an ML-DSA certificate in the handshake, or the hybrid of a classical handshake certificate and an exported authenticator (RFC 9261) — [#3511](../../issues/3511) — blocked: `pq-x509` (#3510), go-truststrap `exported-authenticator`, go-qrdb `connection-admission`
- **paired-device-link** — the phone link on TLS 1.3 with pinned keys in place of Noise; pairing bound to the TLS session; a hybrid proof by default (the transcript and an exported authenticator) — [#3941](../../issues/3941) — blocked: go-truststrap's two-sided pinned TLS (go-truststrap#137)
- **pq-envelopes** — JOSE, COSE, DSSE, attestation results and manifest heads in ML-DSA and hybrid, as a composite where the envelope has one signature — [#3512](../../issues/3512) — open
- **cose-sign-envelopes** — COSE_Sign messages with one signature for each signer, hybrid by default, and one typed refusal of an algorithm — [#3778](../../issues/3778) — blocked: `pq-signer` (#3509), `pq-envelopes` (#3512), `crypto-agility` (#3211)
- **pq-kem-wrap** — ML-KEM and hybrid HPKE suites for key release and key wrapping — [#3513](../../issues/3513) — open
- **pq-hash-based** — SLH-DSA and HSS/LMS, with stateful signing only where the state is safe — [#3514](../../issues/3514) — open
- **pq-cloud-hsm** — the post-quantum keys of cloud key services and PKCS#11 v3.2 tokens — [#3515](../../issues/3515) — open
- **dns01-provider-tags** — DNS-01 providers under service tags, built from the registry, with federated credentials; the provider contract covers record sets, listing included — [#3496](../../issues/3496) — open
- **domain-proof** — fills go-qrdb's trusted-domain proof seam with DNSSEC-validated proof, the re-check and the optional registry lookup; the one rule for certificates, DANE records and the passkey domain; revoke-by-name when a name leaves a tenant — [#3594](../../issues/3594), [docs/plans/3594.md](docs/plans/3594.md) — open
- **tpm-auto-configuration** — `auto: true` on each key of the TPM configuration configures that key from what the device offers, at the TCG default handle; a blank key block is ignored; a handshake key is proven at set-up; the in-memory simulator in test code only — [#3642](../../issues/3642), [docs/plans/3642.md](docs/plans/3642.md) — open
- **enrolment-admission-hook** — a host's named admission hook decides an ACME order at new-order, at a validated attestation challenge and at finalize; a required hook must be registered before the server serves — [#3643](../../issues/3643), [docs/plans/3643.md](docs/plans/3643.md) — open
- **enrolment-outcome-event** — one outcome event per ACME order on every path (issued, refused, failed, expired), the order read by id, the order named on its certificate — [#3644](../../issues/3644), [docs/plans/3644.md](docs/plans/3644.md) — open
- **acme-binding-scope** — an external account binding scoped to identifiers, a profile and a required hook; single use, always expiring, cancellable, its MAC key encrypted — [#3646](../../issues/3646), [docs/plans/3646.md](docs/plans/3646.md) — open
- **acme-order-profile** — an ACME order issues under a named profile (`tls-peer`), with lifetime and renewal point as settings, names from the hook or the binding, and an LDevID from `device-attest-01` — [#3647](../../issues/3647), [docs/plans/3647.md](docs/plans/3647.md) — open
- **enrolment-in-band** — `enroll-01` and `endorse-01` on the device's own connection for a device identifier, every TCG step unchanged; a client preflight that changes nothing — [#3648](../../issues/3648), [docs/plans/3648.md](docs/plans/3648.md) — open
- **tls13-only** — TLS 1.3 only from go-qrdb's one constructor; the version settings removed; no early data, no resumption where a client certificate is checked; the scanner's TLS check on — [#3649](../../issues/3649), [docs/plans/3649.md](docs/plans/3649.md) — blocked: waits on go-qrdb `tls13-only`
- **attestation-keeper** — the device's side of continual attestation in `sdk/go`: a round over the server's fresh nonce, on a timer in active mode and inline at a refused request in passive mode, evidence by kind, a caller's own evidence carried — [#3650](../../issues/3650), [docs/plans/3650.md](docs/plans/3650.md) — blocked: waits on `identity-standing`
- **identity-standing** — the standing of every enrolled device: one record per device, the gate on the tenant's Verifier, wrong evidence revokes the LDevID, old evidence does not, one freshness window always on, continual attestation active or passive — [#3651](../../issues/3651), [docs/plans/3651.md](docs/plans/3651.md) — blocked: waits on go-qrdb `holds` and `attested-connection`
- **attestation-verdict-api** — read standing, list verdicts, place and lift a hold, ask for fresh evidence, on every transport — [#3652](../../issues/3652), [docs/plans/3652.md](docs/plans/3652.md) — blocked: waits on `identity-standing`
- **reference-value-sets** — reference values over time on the Verifier's store: assignment of several sets, staging, a signed baseline, the upgrade procedure, revert, the signed recovery set — [#3653](../../issues/3653), [docs/plans/3653.md](docs/plans/3653.md) — open
- **clustering**, slice `named-databases-on-every-member` — on a clustered xkmsd every member reads and writes every named database, proven on three members in CI — [#4105](../../issues/4105), [docs/plans/4105.md](docs/plans/4105.md) — open; first of the attestation rows
- **clustering**, cluster start with one founder — the first node founds alone, the others join and are added by go-qrdb's RaftOperator; the addresses that may enrol are a list apart from `cluster.peers`; an attested node is admitted by itself, any other by a token or an approval — [#4117](../../issues/4117), [docs/plans/4117.md](docs/plans/4117.md) — blocked: waits on go-qrdb `raft-operator`
- **continuous-attestation**, slices `channel-binding`, `one-collection`, `interval-per-tenant`, `pulled-evidence-kinds` — the pull engine for a device that runs nothing of the stack: a quote bound to the connection it came over, one collection per device at a time, an interval per tenant, DICE evidence beside a TPM quote — [#4107](../../issues/4107), [docs/plans/2088.md](docs/plans/2088.md) — open; the last two wait on `identity-standing` and `attestation-keeper`
- **attestation-verifier-nodes** — the one Verifier in four ways: embedded, in a standalone xkmsd, in each member of a cluster, or as the program `xkms-verifierd` beside any of them — [#4106](../../issues/4106), [docs/plans/4106.md](docs/plans/4106.md) — open; two of its slices wait on nothing
- **key-custody-claims** — where each key is stored, by proof — [#3498](../../issues/3498) — open
- **validation-registry** — module validations by certificate number, signed and logged — [#3499](../../issues/3499) — open
- **attestation-manifest** — the layered, signed manifest of a service — [#3500](../../issues/3500) — open
- **trust-boundary-statement** — who can read, deny or must be trusted, computed from claims — [#3501](../../issues/3501) — open
- **manifest-declarations** — signed, schema-bound, revocable declared claims — [#3502](../../issues/3502) — open
- **manifest-disclosure** — selective disclosure by claim, exact versions to customers by default — [#3503](../../issues/3503) — open
- **manifest-session-binding** — fresh evidence bound to the serving key and the TLS session — [#3504](../../issues/3504) — open
- **manifest-policy** — one filter for release conditions, placement and call policy — [#3505](../../issues/3505) — open
- **manifest-bundle-verifier** — the bundle and its offline verifier — [#3506](../../issues/3506) — open
- **build-provenance-claims** — builder, source, SLSA level, SBOM digest and build tag set of a release as verified claims of the application layer — [#3847](../../issues/3847) — blocked: waits on `attestation-manifest`
- **tcg-rim-import** — a hardware maker's TCG reference manifests and platform certificates taken into the one reference-value store, beside CoRIM — [#3848](../../issues/3848) — open
- **provider-identity** — one credential source by workload identity federation for every cloud backend — [#3495](../../issues/3495) — open
- **provider-placement-claims** — provider-signed placement claims from the instance identity document — [#3497](../../issues/3497) — open
- **xkey-pq** — xkey's enrolment, channel, policy and backup algorithms from the allowed set — [#3516](../../issues/3516) — open
- **single-descriptor-services** — every service this project owns is served from its descriptor through the go-qrdb module seam, with no per-transport handler, route table, tool table or permission table here — [#3550](../../issues/3550), [docs/plans/3550.md](docs/plans/3550.md) — blocked: waits on go-qrdb `module-single-descriptor`, `module-shared-request-policy` and `module-transport-coverage-assert`
- **single-descriptor-clients** — the SDK and the CLI call every service through its generated client over go-qrdb's connections, with no per-transport client here — [#3551](../../issues/3551), [docs/plans/3551.md](docs/plans/3551.md) — blocked: waits on go-qrdb `module-client-connections` and `module-embedded-derivation`
- **publisher-identity** — a publisher certificate for a DNS name, issued on DNS-01, with its key in a KMS backend; consumer go-quicbaas — [#3556](../../issues/3556), [docs/publisher-identity/](docs/publisher-identity/) — open
- **package-signing** — package manifests signed and verified by the image-signing service, each release in the transparency log; consumer go-quicbaas — [#3557](../../issues/3557), [docs/package-signing/](docs/package-signing/) — blocked: `publisher-identity`, `image-signing`, `transparency-log`
- **key-ring-namespaces** — keys under a plugin's prefix usable only by its identity, destroyed together on uninstall; consumer go-quicbaas — [#3558](../../issues/3558), [docs/key-ring-namespaces/](docs/key-ring-namespaces/) — blocked: `attested-key-release`
- **reproducible-builds** — two builds of one commit are byte-identical; CI builds each release target twice and compares — [#3559](../../issues/3559), [docs/plans/3559.md](docs/plans/3559.md) — open

## Future

- **ele-cross-domain-lock** — A55-side lock of an ELE key store on an authenticated M7 request, power-off when the A55 is untrusted (trusted-firmware#50) — [#1802](../../issues/1802) — open
- **hsm-device-protocol** — HSM device is an xkmsd node on the existing service API over mTLS, FRDM-IMX95-PRO first — [#1573](../../issues/1573) — open
- **hsm-self-defence** — lockdown or key wipe as predetermined HSM device responses — [SPEC](docs/SPEC.md#features) — open
- **secure-enclave** — key backend on the Apple Secure Enclave — [#2222](../../issues/2222) — open
- **kmip-backend** — KMIP client key backend for third-party network HSMs, sharing the escrow KMIP client — [SPEC](docs/SPEC.md#features) — open
- **kmip-server** — xkmsd serves KMIP TTLV over mTLS on the existing service layer — [SPEC](docs/SPEC.md#features) — open
- **media-signing** — multi-signer photo and video signing — [go-xkey/docs/roadmap/media.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/media.md) — open
- **piv-i** — PIV-I profiles on FIPS-validated hardware — [go-xkey/docs/roadmap/piv.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/piv.md) — open
- **browser-mode** — the GUI as a WebAuthn-authenticated web app — [go-xkey/docs/roadmap/web.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/web.md) — open

## Dependencies

- Up: go-qrdb v0.59.41-alpha (re-exported through `sdk/go`), go-enclave v0.13.17-alpha, go-luks2 v1.0.38-alpha, go-quicraft v1.0.0-rc.2, go-objstore v0.9.2-alpha, go-truststrap v0.7.1-alpha, go-frost v0.3.1-alpha, go-codec v1.5.1-alpha.
- Up, needed: go-qrdb rows `stored-configuration`, `second-factor-ceremony`, `browser-sign-in`, `sdk-raw-request`, `connection-admission`, `tls13-only`, `holds`, `attested-connection`, `raft-operator`, `module-single-descriptor`, `module-shared-request-policy`, `module-transport-coverage-assert`, `module-client-connections` and `module-embedded-derivation`, and its standalone backup ([#1777](../../../go-qrdb/issues/1777)); go-truststrap two-sided pinned TLS ([#137](../../../go-truststrap/issues/137)), `exported-authenticator` and the validating resolver ([#142](../../../go-truststrap/issues/142)).
- Down: go-quicbaas (SDK re-exports: [#1494](../../issues/1494), [#1532](../../issues/1532), [#1495](../../issues/1495)), trusted-firmware's xkms adapter ([#28](../../../trusted-firmware/issues/28)), go-xkey through `sdk/go`, xkey-android by wire; go-trusted-platform only through go-quicbaas.

### Standards watch

- draft-ietf-rats-corim pinned at -11 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/attestation/refvalue`.
- draft-ietf-lamps-csr-attestation pinned at -29 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/ca`, `pkg/acme`.
- draft-ietf-acme-device-attest pinned at -10 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/acme/challenges/device-attest-01`.
