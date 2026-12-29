# go-xkms roadmap

> **Status: REFERENCE** · Owner: Software Department · Last verified: 2026-10-18

## Mission

Hardware crypto, auth factors, KMS, CA, ACME and TPM policies as services on go-qrdb, with every go-qrdb service re-exported through `sdk/go`.
Scope and boundaries: [docs/SPEC.md](docs/SPEC.md).

## Milestones

- [Working fundamentally: 3-node raft + quicbaas surface](../../milestone/30) — release — due 2026-11-04 — 1 open / 7 closed
- [Dev complete](../../milestone/14) — RC — due 2026-11-09 — 19 open / 42 closed

## Complete

- **attestation-evidence** — RFC 9334 evidence primitives in `sdk/go/evidence` — [v0.48.0-alpha](../../releases/tag/v0.48.0-alpha) — done
- **attested-caller-gate** — `pkg/attestation/peergate` behind go-qrdb's peer-attestation gate — [#1544](../../issues/1544) — done
- **attested-peer** — quote-to-verdict peer attestation behind go-qrdb's attested-caller gate — [v0.9.5-alpha](../../releases/tag/v0.9.5-alpha) — done
- **audit-log** — xkms product audit events into go-qrdb's audit logger — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **auth-factors** — hardware factor adapters behind go-qrdb's `Factor` interface — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **authz-admin-grants** — module permissions granted per role with declared duties — [#1557](../../issues/1557) — done
- **authz-admin-perms-field** — ACME admin decisions from go-qrdb's authorizer, not token claims — [#1557](../../issues/1557) — done
- **authz-admin-routes** — each ACME admin route under its own permission — [#1557](../../issues/1557) — done
- **authz-cert-ou-roles** — subject OU read as the tenant, roles from go-qrdb bindings — [#1557](../../issues/1557) — done
- **authz-cli-roles** — xkmsctl on go-qrdb's role names — [#1557](../../issues/1557) — done
- **authz-loopback-admin** — loopback identity by go-qrdb role ID — [#1557](../../issues/1557) — done
- **authz-method-tables** — method permissions declared on the proto and module seams — [#1557](../../issues/1557) — done
- **authz-owner-grant** — the redundant Owner grant removed — [#1557](../../issues/1557) — done
- **authz-platform-scope** — system-tenant checks by go-qrdb's system-tenant rule — [#1557](../../issues/1557) — done
- **authz-rest-role-ctx** — unused role context helpers removed — [#1557](../../issues/1557) — done
- **authz-role-id** — role lookup by go-qrdb role ID and name — [#1557](../../issues/1557) — done
- **authz-role-reconcile** — built-in roles reconciled by go-qrdb — [#1557](../../issues/1557) — done
- **authz-tenant-bind** — target tenant from go-qrdb's tenant rules — [#1557](../../issues/1557) — done
- **authz-tenant-cross** — tenant CRUD under go-qrdb's cross-tenant permissions — [#1557](../../issues/1557) — done
- **backend-registry** — the external backend registration hook — [v0.52.0-alpha](../../releases/tag/v0.52.0-alpha) — done
- **certificate-authority** — `TrustedCA` root pool, AIA import, DANE TLSA and issuance profiles — [#1438](../../issues/1438) — done
- **clustering** — embedded go-qrdb clustered node behind the `raft` tag — [#1393](../../issues/1393) — done
- **continuous-attestation** — scheduled and on-demand re-attestation of enrolled devices with a published verdict — [#2088](../../issues/2088) — done
- **crypto-backends** — one `Backend` contract with every implementation behind `WITH_*` toggles — [#1513](../../issues/1513) — done
- **datastore** — every subsystem on the deployment's one go-qrdb datastore — [#1345](../../issues/1345) — done
- **device-registry** — paired-device registry, tenant-scoped with go-xkms the verifier in backend mode — [#2093](../../issues/2093) — done
- **dice-tcbinfo-seam** — the `DiceTcbInfo` root-type `vendorInfo` bytes trusted-firmware emits (owner ruling 76, CA m508) — [v0.56.0-alpha](../../releases/tag/v0.56.0-alpha) — done
- **escrow** — KMIP and xkms-federation key escrow — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **fido2-ctap2** — the stack's single FIDO2 CTAP2 client — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **frost-threshold-signing** — RFC 9591 FROST threshold signing under `-tags frost` — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **host-embedding** — the `xkms` ServiceModule mounted in a go-qrdb-embedding host — [v0.41.0-alpha](../../releases/tag/v0.41.0-alpha) — done
- **init-ceremony** — `xkmsd init` single-administrator bootstrap — [#1446](../../issues/1446) — done
- **key-management** — key lifecycle, rotation, versions and operations on every transport — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **kms-key-metadata** — persisted key metadata, deletion protection and usage counters — [#2421](../../issues/2421) — done
- **luks** — FIPS-aware LUKS volume lifecycle with TPM 2.0 passphrase sealing — [#1427](../../issues/1427) — done
- **multi-tenancy** — per-tenant isolation and tenant-scoped keys — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **observability** — Prometheus instrumentation — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **oidc-credentials** — server-side OIDC credentials kept fresh by a leader-elected scheduler — [v0.48.0-alpha](../../releases/tag/v0.48.0-alpha) — done
- **password-vault** — stored password credentials and their access modes — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **pin-management** — the PIN service and its TPM 2.0 backend — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **piv-smartcard** — PIV slot operations as a factor and a CLI/SDK verb — [#1095](../../issues/1095), [#1467](../../issues/1467) — done
- **pkcs11-backend** — xkms as a PKCS#11 client under `-tags pkcs11` — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **pkcs11-provider-module** — the `pkcs11-module` Cryptoki provider — [#1512](../../issues/1512) — done
- **platform-pcr-selection** — the board's boot PCRs for the platform policy, `TPMConfig.PlatformPCRs` (default 7 and 11) — [#1551](../../issues/1551) — done
- **post-quantum** — ML-KEM and ML-DSA key generation and use — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **rbac** — the `auth.Authorizer` seam and xkms permission vocabulary — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **release-engineering** — two-step `-alpha` releases with lockstep tags and the API growth gate — [#1434](../../issues/1434), [#1483](../../issues/1483), [#1055](../../issues/1055), [#1447](../../issues/1447) — done
- **release-signing-key** — the tenant release signing key as default signer of images and CoRIM reference values, with per-repository key naming for go-quicbaas (owner ruling 134) — [#2190](../../issues/2190) — done
- **sealing-and-barrier** — hardware and cloud seal strategies for go-qrdb's barrier — [#33](../../issues/33), [#1426](../../issues/1426) — done
- **sign-server** — node-local sign-only server on an SO_PEERCRED unix socket — [v0.48.0-alpha](../../releases/tag/v0.48.0-alpha) — done
- **signing** — SDK `Sign`/`Verify` with persisted per-blob checksums — [#1442](../../issues/1442) — done
- **ssh-agent-sessions** — xkms-held keys over an ephemeral SSH agent socket — [#54](../../issues/54) — done
- **ssh-keys** — SSH keys, host-key pins and authorized_keys entries on every transport — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **ssh-sessions** — outbound SSH console, `Run`, upload and profiles — [#1448](../../issues/1448) — done
- **symmetric-aead** — AEAD and block modes with the safety tracker under FIPS — [#1512](../../issues/1512) — done
- **tpm2** — EK/SRK lifecycle, IDevID/LDevID issuance, PCR policy and sealed objects — [#1466](../../issues/1466), [#1437](../../issues/1437) — done
- **trust-bootstrap** — the single DANE / Noise / SPKI / Direct / Auto dispatch library — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **user-onboarding** — activation invitations redeemed through WebAuthn or PIV — [#1294](../../issues/1294) — done
- **web-console** — the Svelte console at `/ui/` and the `xkms-console` shell — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **webauthn** — the stack's single WebAuthn relying party — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **xkmsd-configuration** — daemon configuration from defaults, file, environment and flags — [#140](../../issues/140) — done
- **agent** — network agent enrollment, revocation checking and removal — [#671](../../issues/671) — done
- **agent-automation** — PIN and touch automation for headless agents and CI — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **autofill** — browser-extension credential and TOTP autofill — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **ble** — the BLE transport for the phone-as-HSM pairing protocol — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **browser-trust-injection** — trust-store CA injection into Chrome- and Firefox-family browsers — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **device** — client-side agent enrollment and QR-code pairing — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **fido2** — the `xkey fido2` daemon, its IPC verbs and the GUI device host — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **gui** — the Wails desktop GUI — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **headless-webauthn** — programmatic WebAuthn ceremonies — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **xkey-luks** — the fail-closed LUKS2 lock gate shared by CLI and GUI — [#1427](../../issues/1427) — done
- **oath** — TOTP/HOTP credentials, QR scanning and barrier-backed storage — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **oidc** — OIDC relying-party login and the barrier-backed session token store — [#4](../../issues/4) — done
- **password** — static passwords, folders, autofill metadata and session access modes — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **phone** — the phone FIDO2 key backend and its transports — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **phone-hsm** — the phone-as-HSM backend and its pairing protocol — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **piv** — the `xkey piv` CLI and GUI — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **pkcs11** — GUI token management, `PKCS11Transport` and `--backend pkcs11` — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **pkcs11-manager** — the PKCS#11 module/token manager and per-slot registry sync — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **platform-trust** — trust bootstrap, classified truststore and SPKI-pinned platform CA import — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **seal** — go-qrdb's barrier with TPM-policy auto-unseal and the sealed-blob store — [#669](../../issues/669) — done
- **secret-service** — the `org.freedesktop.secrets` D-Bus daemon — [v0.25.0-alpha](../../releases/tag/v0.25.0-alpha) — done
- **setup-wizard** — first-run personal and enterprise setup and SO provisioning — [#432](../../issues/432) — done
- **ssh** — SSH keys, profiles, host keys, connect/console and the GUI SSH services — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **tenant-subject-ou** — the tenant as subject OU on every issued certificate — [#1557](../../issues/1557) — done
- **tpm-policies** — named TPM-authorized policies shared by keys and sealed objects, branches updated only from signed CoRIMs — [#2184](../../issues/2184) — done
- **usb** — the virtual USB CCID smartcard and portable USB disk images — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **http3-listener-switch** — `rest.http3: false` keeps the REST port TCP only, no UDP socket or `Alt-Svc` — [#2653](../../issues/2653) — done
- **virtual-authenticator** — the virtual FIDO2/CTAP2 authenticator over Linux UHID — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done
- **xkeysigner** — `crypto.Signer` over IPC to the GUI's PIV slot — [v0.3.0-alpha](../../releases/tag/v0.3.0-alpha) — done
- **cca-evidence** — Arm CCA platform and realm tokens verified against the vendor root, realm measurements as classed claims — [#2834](../../issues/2834) — done

## Now

- **confidential-vm-provider** — go-enclave's confidential-VM Attester (SEV-SNP and TDX over configfs-tsm) and SEV-SNP derived-key KeyProtector as `pkg/enclaveprovider/confidentialvm`, moved with history; open: the hardware round trip on an SNP guest — [#2380](../../issues/2380), ruling 1234 — open
- **attestation-verifier** — event-log replay against signed CoRIM reference values — [#1443](../../issues/1443) — open
- **boot-evidence** — boot event log replayed into firmware- and boot-layer claims per stage — [#3212](../../issues/3212) — open
- **ima-evidence** — Linux IMA measurement list appraised as os-layer evidence against reference values — [#3213](../../issues/3213) — open
- **acme-issuance** — `sdk/go` `AssemblePossessionCSR` for device-attest-01 finalize — [trusted-firmware #28](../../../trusted-firmware/issues/28), [SPEC](docs/SPEC.md#features) — done; the server refuses any measurements (273) shape but the ruled one and matches its 32 bytes against the registered reference
- **dice-device-identity** — alias claims in the ruled measurements (273) shape, the CoSWID's tag-id, software-name and entity the producer's (CA m463; trusted-firmware's are accepted), open until the server matches the 32 bytes against the registered reference; the root type (hardware or software UDS, from DiceTcbInfo) is in the evidence, the attestation `Result` and device-attest-01, and `dice-idevid` shipped in [#658](../../issues/658), [#1510](../../issues/1510) — [SPEC](docs/SPEC.md#features) — open

## Next

- **unified-login** — one go-qrdb login ceremony for every sign-in method, one session issuer per node, one credential assurance policy — [#3463](../../issues/3463) — open
- **vtpm-instances** — The vTPM Manager runs named instances beside tenant vTPMs, in server or QEMU control mode. — [#2888](../../issues/2888) — open (owner ruling 1968)
- **vtpm-ek-issuance** — The endorsement intermediate issues a vTPM EK certificate only with a fresh, affirming result for the requesting host and a passed residency challenge. — [#2889](../../issues/2889) — open (owner ruling 1968)
- **vtpm-state-package** — Export, backup and migration packages hold the state ciphertext, the state key wrapped to an appraised destination or a tenant backup key, the generation and a signature, in a canonical encoding. — [#2890](../../issues/2890) — open (owner ruling 1968)
- **virtual-tpm-appraisal** — The vTPM layer is appraised in the order of design §3.1 item 9, with the binding quote; a key release accepts the result where its condition allows a virtual TPM. — [#3089](../../issues/3089), [docs/plans/3089.md](docs/plans/3089.md) — open (owner ruling 1968)
- **confidential-vm-appraisal** — SNP reports, SVSM vTPM service attestation (manifest versions 0 and 1), the report-bound register and TDX quotes with RTMR and CCEL replay are appraised against reference values and TCB floors, giving boundary and register classes. — [#2892](../../issues/2892) — open (owner ruling 1968)
- **measurement-register** — one register interface with four backends (`tpm`, `svsm-vtpm`, `report-bound`, `tdx-rtmr`), each naming its boundary; go-quicbaas's launch path drives it — [#3797](../../issues/3797), [docs/plans/3797.md](docs/plans/3797.md) — open
- **build-provenance-claims** — builder, source, SLSA level, SBOM digest and build tag set of a release as verified claims of the application layer — [#3847](../../issues/3847) — blocked: waits on `attestation-manifest`
- **tcg-rim-import** — a hardware maker's TCG reference manifests and platform certificates taken into the one reference-value store, beside CoRIM — [#3848](../../issues/3848) — open
- **acme-issuance** — admin listeners, goodkey/zlint finalize, CT precertificates — [#795](../../issues/795), [#796](../../issues/796), [#797](../../issues/797), [#798](../../issues/798) — done
- **acme-issuance** — `tls-alpn-01`, the address ranges the server may call, the answers and ends of an order, `replaces` in the client, the renewal service, one client in `sdk/go`, the admin window's pages — [#1667](../../issues/1667), [#4133](../../issues/4133), [#4134](../../issues/4134), [docs/plans/1667.md](docs/plans/1667.md) — open
- **trust-roots** — one purpose-classified root store on a qrdb DAO — [Dev complete](../../milestone/14) — open
- **image-signing** — DSSE/in-toto image signatures as OCI referrers with `VerifyImage` — [Dev complete](../../milestone/14) — open
- **transparency-log** — CA transparency log on go-qrdb's verifiable-log type — [Dev complete](../../milestone/14) — blocked: go-qrdb #721/#722
- **qrdb-crypto-provider-seam** — go-xkms's hardware signer and key providers passed into the embedded go-qrdb node's crypto provider seams (owner ruling 131) — [SPEC](docs/SPEC.md#features) — blocked: go-qrdb item 144 (head-signer seam and the remaining provider seams)
- **workload-identity** — tenant as SPIFFE trust domain, SVIDs through ACME — [Dev complete](../../milestone/14) — blocked: go-qrdb `spiffe://<tenant>/...` support
- **ota-image-keys** — one OTA image-signing key per trusted-firmware board id — [Dev complete](../../milestone/14) — blocked: go-qrdb #737 (OTA activate/confirm permissions)
- **key-policy-and-crypto** — key-management, key-policy, key-safety and crypto-utility RPCs in `xkms.v1` for go-quicbaas (DEK is go-qrdb's `DEKClient`) — [#1681](../../issues/1681), [Dev complete](../../milestone/14) — open
- **key-version-cas** — `rotateKey` writes the version record as a compare-and-swap against the record read before the rotation, and orphan cleanup never deletes a version newer than it; after the next release it is pinned into go-quicbaas, replacing the fence go-quicbaas #2469 adds — [#2218](../../issues/2218), [SPEC](docs/SPEC.md#features) — open
- **kms-caller-identity** — every KMS call takes its tenant from the ctx identity — [#2415](../../issues/2415) — open
- **kms-key-state** — persisted key state with a deletion window and purge — [#2416](../../issues/2416) — open
- **kms-max-keys** — key create, import and copy reserve go-qrdb `MaxKeys` quota — [#2424](../../issues/2424) — open
- **kms-embedded-stores** — `NewEmbeddedService` wires key-version, key-policy stores and audit logger — [#2423](../../issues/2423) — open
- **kms-dek-lifecycle** — named per-tenant DEKs under a KEK: create, rotate, rewrap, destroy — [#2418](../../issues/2418) — open
- **kms-rotation-scheduler** — keys with `AutoRotate` rotated when due by a host tick, once across nodes — [#2417](../../issues/2417) — open
- **kms-rotate-on-limit** — crossing a usage-limit threshold marks the key due for the next rotation tick — [#2420](../../issues/2420) — open
- **kms-key-use-audit** — one audit event per key-use decision, allow or deny; no use without its record — [#2419](../../issues/2419) — open
- **threshold-ca** — CA issuance by a quorum of key shares, with resharing on membership change and every ceremony logged — [#2833](../../issues/2833) — open
- **pq-signer** — one signer for ML-DSA keys from any backend, for hybrid pairs and for composites, the two keys in two backends if need be — [#3509](../../issues/3509) — open
- **pq-cloud-hsm** — the post-quantum keys of cloud key services and PKCS#11 v3.2 tokens — [#3515](../../issues/3515) — open
- **manifest-declarations** — signed, schema-bound, revocable declared claims — [#3502](../../issues/3502) — open
- **gpu-evidence** — an evidence format for confidential GPU attestation reports, verified against the GPU vendor root and bound to the confidential VM's report — [#2835](../../issues/2835) — open
- **hsm-device-protocol** — HSM device is an xkmsd node on the existing service API over mTLS, FRDM-IMX95-PRO first — [#1573](../../issues/1573) — open
- **host-node** — one `sdk/go` entry point starts a go-qrdb node with go-xkms at every seam, for xkmsd and for every host; consumer go-quicbaas `composition` — [#3547](../../issues/3547), [docs/plans/3547.md](docs/plans/3547.md) — open
- **hsm-self-defence** — lockdown or key wipe as predetermined HSM device responses — [#2655](../../issues/2655) — open
- **device-policy-document** — a tenant's device-share policy stored, signed and served to its hosts — [#3214](../../issues/3214) — open
- **attested-workload-identity** — issue a workload's short-lived SVID only on affirming evidence — [#3060](../../issues/3060), [docs/attested-workload-identity/](docs/attested-workload-identity/), [docs/plans/3060.md](docs/plans/3060.md) — open; the condition waits on `identity-standing` and `verifier-appraisal-seam`
- **kubernetes-token-signer** — the external service-account signer over a tenant key held in go-xkms — [#3073](../../issues/3073) — open
- **backend-credentials** — backend secrets under `credentials.seal_strategy` and `credential://` resolution — [#1502](../../issues/1502), [#1516](../../issues/1516), [#1517](../../issues/1517) — done; open: the one store's key wrapped in hardware and the platform store removed, [#2412](../../issues/2412), [docs/plans/2412.md](docs/plans/2412.md)
- **platform-secrets** — platform secret storage and resolution — [v0.9.0-alpha](../../releases/tag/v0.9.0-alpha) — done; open: the one secrets service through the SDK and `xkmsctl secret`, [#2413](../../issues/2413), [docs/plans/2413.md](docs/plans/2413.md)
- **backend-registry** — `xkmsd` builds every backend from the registry, with no closed configuration — [#3492](../../issues/3492) — open

## Later

- **single-node-install** — one xkmsd on one Linux host from the release assets, sealed again and unsealed after a restart; Dogfood milestone — [#3659](../../issues/3659) — open
- **node-backup-restore** — back up and restore the whole data directory of a single xkmsd; Dogfood milestone — [#3660](../../issues/3660) — blocked: go-qrdb #1777
- **data-directory-upgrade** — an alpha opens the data directory of the release before it; Dogfood milestone — [#3661](../../issues/3661) — blocked: owner decision on `public-surface-stability`
- **android-signing** — sign an APK and an App Bundle with a key held in go-xkms, through the PKCS#11 module; Dogfood milestone — [#3662](../../issues/3662) — open
- **sbom** — signed CycloneDX SBOM per released artifact; licence check on every PR against `docs/licence-allowlist` (owner rulings 2121, 2122) — [#3608](../../issues/3608) — planned
- **release-statement** — one signed statement for each release that names every asset and image by digest, made and checked by `xkmsctl release sign` and `verify` for every project — [#3991](../../issues/3991) — planned
- **docs-match-main** — the SPEC statuses, every `docs/<feature>/` folder, the README, the API and SDK reference and the operator guides describe what main does today — [#3658](../../issues/3658) — open
- **second-factor** — the second factor for the stack: TOTP and recovery codes checked by go-xkms after the first proof, one `pkg/oath` moved from go-xkey, a per-tenant setting `off`, `optional` or `required` in the assurance policy — [#3543](../../issues/3543) — blocked: `unified-login`, go-qrdb #2760 (`second-factor-ceremony`)
- **console-sign-in-proofs** — `@go-xkms/svelte-auth` as the passkey and PIV proofs on top of go-qrdb's sign-in package; its browser-storage token store goes; released as a signed artifact (company ruling 2229) — [#4053](../../issues/4053) — blocked: go-qrdb `browser-sign-in`, `unified-login`
- **passkey-held-tenant** — the secret and the proof of a tenant held by its owner's passkey: the WebAuthn `prf` extension at sign-up, one evaluation shared with the password vault, cards and tokens beside it, the keys of a security officer, the check of a passkey's signature over a tenant's init statement, the routes, the consoles' sign-in and `xkmsctl`; seam go-qrdb `passkey-held-tenant` — [#4502](../../issues/4502), [docs/plans/4502.md](docs/plans/4502.md) — open; slices 1 and 2 wait on nothing, the rest on go-qrdb `passkey-held-tenant` and `unified-login`
- **typescript-sdk-composition** — `@go-xkms/sdk` uses `@qrdb/sdk`, passes its clients on and models nothing again; consumer go-quicbaas — [#4054](../../issues/4054), [docs/plans/4054.md](docs/plans/4054.md) — open; the shared sign-in waits on go-qrdb `browser-sign-in`, slice `sdk-fetch`
- **client-desktop-app** — the desktop app of `xkmsctl`: the program moves here from xkms-console, with its own frame on the console's released screens, one bridge call and a local engine in process; in a build only under the tag `desktop` (`gui` is renamed), released for Linux beside the plain command line; the loopback engine and its bearer token go — [#4055](../../issues/4055), [docs/plans/4055.md](docs/plans/4055.md) — open; the bridge waits on go-qrdb `sdk-raw-request`, the local engine on `embedded-client`
- **web-console-switch** — `xkmsd`'s web console is in a build only under the tag `webui`; `noui` and the setting `ui.enabled` go; both builds are released — [#4073](../../issues/4073), [docs/plans/4073.md](docs/plans/4073.md) — open
- **console-bundle-embed** — a `webui` build embeds the released console bundle, pulled by digest and verified against one pin file — [#3588](../../issues/3588) — blocked: xkms-console `console-package`
- **kms-dek-rewrap-job** — resumable job rewraps every named DEK under the current KEK version — [#2422](../../issues/2422) — open
- **embedded-client** — one embedded client carries every key backend, one datastore, the permission check, the trust roots, TPM policies, SSH and the CA (company ruling 2235); consumer go-xkey — [#4059](../../issues/4059), [docs/plans/4059.md](docs/plans/4059.md) — open; its first two slices wait on nothing, the client waits on go-qrdb `module-embedded-derivation`, its init step on `host-node` and `seed-signing`
- **sdk-client-value** — the `sdk/go` client is a value; no process-wide service and no global call; consumers go-xkey, go-quicbaas, go-trusted-platform — [#4060](../../issues/4060), [docs/plans/4060.md](docs/plans/4060.md) — open; its first slice waits on nothing
- **current-standards** — every pinned standard is the publisher's current one and the code follows it: EK profile 2.7, device identity 1.10, platform certificate 2.1, CoRIM -12, CSR attestation -35, KMIP 2.1, PKCS#11 3.2, RFC 9846 and 9864 (company ruling 2294) — [#4116](../../issues/4116), [docs/plans/4116.md](docs/plans/4116.md) — open
- **tpm-one-lock** — one lock for the TPM, inside the TPM object; consumers go-xkey, go-trusted-platform — [#4061](../../issues/4061), [docs/plans/4061.md](docs/plans/4061.md) — blocked: #3949
- **product-configuration** — go-xkms's keys declared once in go-qrdb's one registry, a go-qrdb key under go-qrdb's name, cluster keys in go-qrdb's store, xkmsd and the tools on go-qrdb's loader; takes go-qrdb `stored-configuration`; consumer go-quicbaas `product-configuration` — [#3605](../../issues/3605), [docs/plans/3605.md](docs/plans/3605.md) — blocked: go-qrdb `stored-configuration` (go-qrdb #2813)
- **ca-host-exports** — `sdk/go` exports `ErrTCGEKCertUntrusted` and `TCGConfig` beside the CA names it has; consumer go-quicbaas — [#3548](../../issues/3548), [docs/plans/3548.md](docs/plans/3548.md) — open
- **ca-ek-anchors** — the CA's EK chain check reads its trust anchors from the trust store on every check; consumer go-quicbaas — [#3549](../../issues/3549), [docs/plans/3549.md](docs/plans/3549.md) — blocked: `trust-roots`
- **acme-issuance** — one ACME client library, `pkg/acme/client`, behind two front ends: xkey `acme` and `cmd/acme-client` (GUI under the window's tag, `gui` today and `desktop` under `client-desktop-app`; headless without it) — [SPEC](docs/SPEC.md#features) — open
- **acme** — the `xkey acme` namespace (account, enroll, endorse, renew, revoke) over `pkg/acme/client` through `sdk/go` — [#2085](../../issues/2085), [SPEC](docs/SPEC.md#xkey) — done
- **ca** — standalone xkey CA, local or remote-only; the local CA is a user CA and keeps no transparency log — [#2627](../../issues/2627) — open
- **device-configuration** — pre-defined device configurations downloaded over enroll-01 — [SPEC](docs/SPEC.md#features) — open
- **device-endorsement** — endorse-01 by an admin's QR-code approval, TOFU for bootstrapped nodes — [SPEC](docs/SPEC.md#features) — open
- **pkcs11-key-protector** — go-enclave's sealing keys under a secure element or an HSM, with a pure-Go PKCS#11 loader and `providertest` run in full on SoftHSM — [#4157](../../issues/4157) — open
- **enrollment-ek-required** — the inherited go-qrdb setting that enroll-01 and endorse-01 require a TPM EK — [SPEC](docs/SPEC.md#features) — open
- **device-security-event-evidence** — a device's tamper-response record reaches go-xkms as RFC 9334 Evidence — [#1765](../../issues/1765) — blocked: owner ruling on the binding
- **device-share-policy** — device sharing under the `device:*` permissions of tenant Admin and Owner — [SPEC](docs/SPEC.md#features) — blocked: go-qrdb gap
- **device-policy-source** — xkey applies the stricter of its SO-sealed and the go-xkms device policy — [SPEC](docs/SPEC.md#features) — open
- **verifier-appraisal-seam** — the go-quicbaas appraisal code and reference-values store moved into go-xkms `pkg/attestation` with history, re-exported by go-quicbaas — [SPEC](docs/SPEC.md#features) — open
- **password-vault-usb** — the five per-user vault verbs over the USB transport to the paired phone's `pkg/staticpw` vault, called by the xkey CLI over `usb://`, consumed by xkey-android #15 and #55 — [SPEC](docs/SPEC.md#features) — open
- **phone-vault-read** — one entry of a paired phone's own vault read by its name over the USB transport — [#4131](../../issues/4131) — blocked: `password-vault-usb`
- **phone-key-decapsulation** — a key on a paired phone opens an HPKE seal without the private key or the sealed bytes leaving their side — [#4193](../../issues/4193) — open
- **vault-factor-rule** — a tenant's rule that a personal vault opens only with a key used with its PIN, proven when the key is added — [#4132](../../issues/4132), [docs/plans/4132.md](docs/plans/4132.md) — open; slices 6 and 7 wait on `unified-login`
- **pairingproto-usb-export** — `sdk/go/pairingproto` re-exports the raw USB accessory transport behind the `usb` tag — open
- **dpop-signer** — DPoP proofs signed through a hardware-capable signer interface — open
- **authz-claim-roles** — roles from go-qrdb, not IdP or token claims — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-device-onboarding** — onboarding as users:invite and device-onboarding permissions — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-holds-role** — role membership from go-qrdb — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-mtls-tenant** — xkmsd mTLS tenant by `qrdbsdk.TenantFromClientCert` — [Dev complete](../../milestone/14) — open
- **authz-object-owner** — object tenancy on go-qrdb's tenant rule — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-peercred-admission** — unix-socket peer admission through go-qrdb — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-peercred-roles** — peer-credential roles by go-qrdb role ID — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-permission-vocabulary** — go-qrdb's permission constants, xkms-only ones registered — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-shared-password** — shared-password override as a go-qrdb permission — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-tenant-iam** — cross-tenant user and role administration — [Dev complete](../../milestone/14) — blocked: go-qrdb #683
- **authz-tenant-ou** — the tenant as subject OU on every issuance path — [Dev complete](../../milestone/14) — open
- **authz-token-perms** — permissions dropped from ACME admin token claims — [Dev complete](../../milestone/14) — open
- **authz-ui-matrix** — UI permissions from a go-qrdb listing resolved for the caller — [Dev complete](../../milestone/14) — blocked: go-qrdb gap
- **authz-xkey-uid0** — xkey audit access by `audit:read` — [Dev complete](../../milestone/14) — open
- **xkey-sdk-only** — xkey on `sdk/go` only, every feature kept in both modes and nothing removed: standalone on the embedded transport, against a server on the remote transport. 176 xkey `.go` files, all `_test.go`, import 34 root `pkg/` packages, most `pkg/pairingproto` (70), `pkg/attestation/truststore` (35), `pkg/trust/bootstrap` (31), `pkg/oidc` (27) and `pkg/fido2/authenticator` (24). One PR per package set, in order: pairing and trust (`pairingproto`, `trust/bootstrap`, `attestation/*`), FIDO2 (`fido2/*`), OIDC (`oidc/*`), storage and keys (`storage`, `types`, `xkms`, `backend/software`, `auth`, `autofill`), CA and API (`ca/*`, `certstore`, `crypto/spki`, `api/*`), TPM (`tpm2/*`, `localtpm`), test helpers (`testutil/*`, `testing/enclavetest`) — [Dev complete](../../milestone/14) — open
- **xkey-ci-coverage** — Nested Module Tests runs xkey with `-cover` against its `COVERAGE_THRESHOLD` of 90; today no CI workflow measures xkey coverage, and the root `make coverage` gate cannot reach the nested module — [Dev complete](../../milestone/14) — open
- **xkey-sdk-only** — after RC, xkey moves to its own repository, pinned on a released go-xkms; xkey-android is already separate — [SPEC](docs/SPEC.md#features) — blocked: after RC
- **seed-signing** — sign the first-boot seed and supply the verification go-qrdb's seed seam calls; `xkmsd init` writes and signs a local seed where none is supplied and no seed key is pinned, outside go-qrdb's strict posture — [SPEC](docs/SPEC.md#features) — open
- **public-surface-stability** — every public surface listed with its version and guarded against incompatible change from the release-candidate freeze — [SPEC](docs/SPEC.md#features) — open
- **crypto-agility** — every cryptographic choice an identified, policy-limited parameter with a default — [#3211](../../issues/3211), [docs/crypto-agility/](docs/crypto-agility/) — open
- **hardware-root-endorsement** — endorse a device's attestation key on evidence from its hardware root of trust, by a registered format — [#3491](../../issues/3491), [docs/hardware-root-endorsement/](docs/hardware-root-endorsement/) — open
- **attested-key-release** — release a tenant key or secret to a remote caller only against appraised evidence — [docs/attested-key-release/](docs/attested-key-release/) — open
- **kubernetes-pki** — certificate profiles for a tenant's Kubernetes cluster — [docs/kubernetes-pki/](docs/kubernetes-pki/) — open
- **kubernetes-kms-plugin** — KMS v2 plugin that encrypts Kubernetes data at rest with a tenant key — [docs/kubernetes-kms-plugin/](docs/kubernetes-kms-plugin/) — open
- **kubernetes-pod-certificates** — sign Kubernetes pod certificates as the unit's x509-SVID — [docs/kubernetes-pod-certificates/](docs/kubernetes-pod-certificates/) — open
- **attested-cluster-join** — issue a clustered node's certificate and unseal its barrier only on appraised evidence — [docs/attested-cluster-join/](docs/attested-cluster-join/) — open
- **luks-key-release** — open a LUKS2 volume with a keyslot credential released on evidence; accept the integrity modes go-luks2 offers ([#4064](../../issues/4064)) — [docs/luks-key-release/](docs/luks-key-release/) — open
- **image-key-wrap** — the ocicrypt key-provider wrap and release of image layer keys under a tenant image key — [docs/image-key-wrap/](docs/image-key-wrap/) — open
- **state-key-provider** — OpenTofu state encryption with a key that stays in go-xkms — [SPEC](docs/SPEC.md#features) — open
- **ca-continuity** — a re-created deployment keeps a CA chain its earlier clients trust — [SPEC](docs/SPEC.md#features) — open
- **inspection-authority** — a tenant's inspection authority; one-hour signing certificates to attested callers, limited by name — [#3791](../../issues/3791), [docs/plans/3791.md](docs/plans/3791.md) — open
- **service-principals** — the built-in name `xkms` on a role that is data, created by the install step from the release's signed declaration, in a locally signed seed where `xkmsd init` is supplied none; no grant in code — [#3796](../../issues/3796), [docs/plans/3796.md](docs/plans/3796.md) — open
- **se051** — key backend on the NXP EdgeLock SE051 secure element over I2C — [#2228](../../issues/2228) — blocked: `backend-conformance` (#3494)
- **secrets-backends** — AWS, GCP and Azure secret-manager backends for go-qrdb's credential store with envelope custody — [#2821](../../issues/2821) — open
- **backend-conformance** — one exported conformance suite for every key backend, live clouds on a schedule — [#3494](../../issues/3494) — open
- **pq-capability-matrix** — every backend declares its post-quantum key shapes, probed — [#3507](../../issues/3507) — open
- **pq-key-surface** — ML-DSA and ML-KEM keys on every transport and the CLI, with encryption to an ML-KEM key by HPKE — [#3508](../../issues/3508) — open
- **pq-x509** — ML-DSA certificates on the single issuance path, related certificates (RFC 9763), alternative signatures verified only; composite issuance is [#3946](../../issues/3946) — [#3510](../../issues/3510) — open
- **pq-tls-auth** — channel authentication by class: an ML-DSA certificate in the handshake, or the hybrid of a classical handshake certificate and an exported authenticator (RFC 9261) — [#3511](../../issues/3511) — blocked: `pq-x509` (#3510), go-truststrap `exported-authenticator`, go-qrdb `connection-admission`
- **paired-device-link** — the phone link on TLS 1.3 with pinned keys in place of Noise; pairing bound to the TLS session; a hybrid proof by default (the transcript and an exported authenticator) — [#3941](../../issues/3941) — [plan](docs/plans/3941.md); its contract and vectors can start; the session waits on go-truststrap's two-sided pinned TLS (go-truststrap#137)
- **pq-envelopes** — JOSE, COSE, DSSE, attestation results and manifest heads in ML-DSA and hybrid, as a composite where the envelope has one signature — [#3512](../../issues/3512) — open
- **cose-sign-envelopes** — COSE_Sign messages with one signature for each signer, hybrid by default, and one typed refusal of an algorithm — [#3778](../../issues/3778), [docs/plans/3778.md](docs/plans/3778.md) — open; its last slice waits for go-qrdb `module-mcp-derivation`
- **pq-kem-wrap** — ML-KEM and hybrid HPKE suites for key release and key wrapping — [#3513](../../issues/3513) — open
- **pq-hash-based** — SLH-DSA and HSS/LMS, with stateful signing only where the state is safe — [#3514](../../issues/3514) — open
- **shared-file-keys** — the key of a tree of shared files, released to a proven machine of a granted identity, and its two uses in the agility contract; consumer go-quicbaas `file-service` — [#4252](../../issues/4252) — blocked: **attested-key-release**
- **pkcs11-optee-token** — the `pkcs11` backend against OP-TEE's PKCS#11 trusted application, proven in an emulated secure world — [#4147](../../issues/4147) — blocked: `backend-conformance` (#3494), `pq-capability-matrix` (#3507)
- **dns01-provider-tags** — DNS-01 providers under service tags, built from the registry, with federated credentials; the provider contract covers record sets, listing included — [#3496](../../issues/3496) — open
- **domain-proof** — fills go-qrdb's trusted-domain proof seam with DNSSEC-validated proof, the re-check and the optional registry lookup; the one rule for certificates, DANE records and the passkey domain; revoke-by-name when a name leaves a tenant — [#3594](../../issues/3594), [docs/plans/3594.md](docs/plans/3594.md) — open
- **validating-resolver** — one DNSSEC-validating resolver from the root, with no cache, with named keys and a validation policy per name, for the domain proof, DNS-01, CAA, DANE and plugin egress; built in go-truststrap and re-exported here — [#3595](../../issues/3595), [docs/plans/3595.md](docs/plans/3595.md) — blocked: go-truststrap's resolver (go-truststrap#142)
- **pin-management** — one PIN generator beside the password generator, exported in `sdk/go`, for go-xkey's setup wizard — [#3597](../../issues/3597) — open
- **tpm-auto-configuration** — `auto: true` on each key of the TPM configuration configures that key from what the device offers, at the TCG default handle; a blank key block is ignored; a handshake key is proven at set-up; the in-memory simulator in test code only — [#3642](../../issues/3642), [docs/plans/3642.md](docs/plans/3642.md) — open
- **tenant-domain-certificates** — the server certificate of a strict tenant's trusted domain, for go-qrdb's relay and serving nodes — [#4182](../../issues/4182) — blocked: go-qrdb `tenant-l4-passthrough` (go-qrdb#2728), go-qrdb `tenant-login-routing` (go-qrdb#2733)
- **fido2-require-resident-key** — a setting of the virtual authenticator that refuses a passkey that is not resident; consumer go-xkey — [#4173](../../issues/4173) — open
- **enrolment-admission-hook** — a host's named admission hook decides an ACME order at new-order, at a validated attestation challenge and at finalize; a required hook must be registered before the server serves — [#3643](../../issues/3643), [docs/plans/3643.md](docs/plans/3643.md) — open
- **enrolment-outcome-event** — one outcome event per ACME order on every path (issued, refused, failed, expired), the order read by id, the order named on its certificate — [#3644](../../issues/3644), [docs/plans/3644.md](docs/plans/3644.md) — open
- **endorsement-approval-hook** — a host is asked before and told after an endorsement approval — [#3645](../../issues/3645), [docs/plans/3645.md](docs/plans/3645.md) — blocked: waits on `device-endorsement`
- **acme-binding-scope** — an external account binding scoped to identifiers, a profile and a required hook; single use, always expiring, cancellable, its MAC key encrypted — [#3646](../../issues/3646), [docs/plans/3646.md](docs/plans/3646.md) — open
- **acme-order-profile** — an ACME order issues under a named profile (`tls-peer`), with lifetime and renewal point as settings, names from the hook or the binding, and an LDevID from `device-attest-01` — [#3647](../../issues/3647), [docs/plans/3647.md](docs/plans/3647.md) — open
- **enrolment-in-band** — `enroll-01` and `endorse-01` on the device's own connection for a device identifier, every TCG step unchanged; a client preflight that changes nothing — [#3648](../../issues/3648), [docs/plans/3648.md](docs/plans/3648.md) — open
- **tls13-only** — TLS 1.3 only from go-qrdb's one constructor; the version settings removed; no early data, no resumption where a client certificate is checked; the scanner's TLS check on — [#3649](../../issues/3649), [docs/plans/3649.md](docs/plans/3649.md) — open
- **attestation-keeper** — the device's side of continual attestation in `sdk/go`: a round over the server's fresh nonce, on a timer in active mode and inline at a refused request in passive mode, evidence by kind, a caller's own evidence carried — [#3650](../../issues/3650), [docs/plans/3650.md](docs/plans/3650.md) — open
- **identity-standing** — the standing of every enrolled device: one record per device, the gate on the tenant's Verifier, wrong evidence revokes the LDevID, old evidence does not, one freshness window always on, continual attestation active or passive — [#3651](../../issues/3651), [docs/plans/3651.md](docs/plans/3651.md) — blocked: waits on go-qrdb `holds` and `attested-connection`
- **attestation-verdict-api** — read standing, list verdicts, place and lift a hold, ask for fresh evidence, on every transport — [#3652](../../issues/3652), [docs/plans/3652.md](docs/plans/3652.md) — blocked: waits on `identity-standing`
- **tpm-policy-offline-record** — a host that unseals before the datastore opens gets the next epoch's binding record before the counter moves; a branch update can be undone — [#4197](../../issues/4197) — open
- **reference-value-sets** — reference values over time on the Verifier's store: assignment of several sets, staging, a signed baseline, the upgrade procedure, revert, the signed recovery set — [#3653](../../issues/3653), [docs/plans/3653.md](docs/plans/3653.md) — open
- **clustering**, slice `named-databases-on-every-member` — on a clustered xkmsd every member reads and writes every named database, proven on three members in CI — [#4105](../../issues/4105), [docs/plans/4105.md](docs/plans/4105.md) — open; first of the attestation rows
- **clustering**, cluster start with one founder — the first node founds alone, the others join and are added by go-qrdb's RaftOperator; the addresses that may enrol are a list apart from `cluster.peers`; an attested node is admitted by itself, any other by a token or an approval — [#4117](../../issues/4117), [docs/plans/4117.md](docs/plans/4117.md) — blocked: waits on go-qrdb `raft-operator`
- **continuous-attestation**, slices `channel-binding`, `one-collection`, `interval-per-tenant`, `pulled-evidence-kinds` — the pull engine for a device that runs nothing of the stack: a quote bound to the connection it came over, one collection per device at a time, an interval per tenant, DICE evidence beside a TPM quote — [#4107](../../issues/4107), [docs/plans/2088.md](docs/plans/2088.md) — open; the last two wait on `identity-standing` and `attestation-keeper`
- **attestation-verifier-nodes** — the one Verifier in four ways: embedded, in a standalone xkmsd, in each member of a cluster, or as the program `xkms-verifierd` beside any of them — [#4106](../../issues/4106), [docs/plans/4106.md](docs/plans/4106.md) — open; two of its slices wait on nothing
- **key-custody-claims** — where each key is stored, by proof — [#3498](../../issues/3498) — open
- **validation-registry** — module validations by certificate number, signed and logged — [#3499](../../issues/3499) — open
- **attestation-manifest** — the layered, signed manifest of a service — [#3500](../../issues/3500), [#4136](../../issues/4136) — open
- **trust-boundary-statement** — who can read, deny or must be trusted, computed from claims — [#3501](../../issues/3501) — open
- **tenant-ca-definitions** — a tenant's certificate authorities as definitions: read, update, delete and lookup by name on every transport; a revocation list for each authority; a delete refused while a certificate is valid — [#4125](../../issues/4125), [docs/plans/4125.md](docs/plans/4125.md) — open; consumer go-quicbaas `iac-contract-extended`
- **manifest-disclosure** — selective disclosure by claim, exact versions to customers by default — [#3503](../../issues/3503) — open
- **manifest-session-binding** — fresh evidence bound to the serving key and the TLS session — [#3504](../../issues/3504) — open
- **manifest-policy** — one filter for release conditions, placement and call policy — [#3505](../../issues/3505) — open
- **manifest-bundle-verifier** — the bundle and its offline verifier — [#3506](../../issues/3506) — open
- **provider-identity** — one credential source by workload identity federation for every cloud backend — [#3495](../../issues/3495) — open
- **provider-placement-claims** — provider-signed placement claims from the instance identity document — [#3497](../../issues/3497) — open
- **xkey-pq** — xkey's enrolment, channel, policy and backup algorithms from the allowed set — [#3516](../../issues/3516) — open
- **attestation-results** — per-layer attestation results with a trust vector and a class and proof per claim — [#2820](../../issues/2820) — open
- **single-descriptor-services** — every service this project owns is served from its descriptor through the go-qrdb module seam, with no per-transport handler, route table, tool table or permission table here — [#3550](../../issues/3550), [docs/plans/3550.md](docs/plans/3550.md) — blocked: waits on go-qrdb `module-single-descriptor`, `module-shared-request-policy` and `module-transport-coverage-assert`
- **single-descriptor-clients** — the SDK and the CLI call every service through its generated client over go-qrdb's connections, with no per-transport client here — [#3551](../../issues/3551), [docs/plans/3551.md](docs/plans/3551.md) — blocked: waits on go-qrdb `module-client-connections` and `module-embedded-derivation`
- **publisher-identity** — a publisher certificate for a DNS name, issued on DNS-01, with its key in a KMS backend; consumer go-quicbaas — [#3556](../../issues/3556), [docs/publisher-identity/](docs/publisher-identity/) — open
- **package-signing** — package manifests signed and verified by the image-signing service, each release in the transparency log; consumer go-quicbaas — [#3557](../../issues/3557), [docs/package-signing/](docs/package-signing/) — blocked: `publisher-identity`, `image-signing`, `transparency-log`
- **key-ring-namespaces** — keys under a plugin's prefix usable only by its identity, destroyed together on uninstall; consumer go-quicbaas — [#3558](../../issues/3558), [docs/key-ring-namespaces/](docs/key-ring-namespaces/) — blocked: `attested-key-release`
- **secure-boot-keys** — a deployment's UEFI Secure Boot keys by their use, with a key for images that run and one for the installer, each with its own signing permission; consumer go-trusted-platform — [#4248](../../issues/4248) — open
- **reproducible-builds** — two builds of one commit are byte-identical; CI builds each release target twice and compares — [#3559](../../issues/3559), [docs/plans/3559.md](docs/plans/3559.md) — open
- **qrdb-commands** — `xkmsctl` mounts go-qrdb's command groups and `sdk/go` re-exports go-qrdb's barrier, ceremony, backup, audit, invitation and group clients — [#4126](../../issues/4126), [docs/plans/4126.md](docs/plans/4126.md) — open; slice 2 waits on go-qrdb `exported-commands`
- **key-migration** — plan, run, check and retire the move of many keys between backends, by copy or by a new version — [#4127](../../issues/4127), [docs/plans/4127.md](docs/plans/4127.md) — open
- **password-group-sharing** — a vault entry is shared with go-qrdb groups, read or write; the local team store goes — [#4128](../../issues/4128), [docs/plans/4128.md](docs/plans/4128.md) — open
- **piv-slot-profiles** — ready certificate profiles for the four PIV card keys, with the key types SP 800-78-5 allows — [#4129](../../issues/4129), [docs/plans/4129.md](docs/plans/4129.md) — open
- **piv-card-sealing** — a CanoKey or a YubiKey seals data and holds symmetric keys through the `pkcs11` backend, the locking key staying in the card — [#4251](../../issues/4251) — open, plan first
- **smartcard-hsm** — set up a SmartCard-HSM or Nitrokey HSM with a split backup key, and back up and restore its keys, wrapped, to a second device — [#4130](../../issues/4130), [docs/plans/4130.md](docs/plans/4130.md) — blocked: `key-migration`, `backend-conformance`

## Future

- **ele-cross-domain-lock** — A55-side lock of an ELE key store on an authenticated M7 request, power-off when the A55 is untrusted (trusted-firmware#50) — [#1802](../../issues/1802) — open
- **secure-enclave** — key backend on the Apple Secure Enclave — [#2222](../../issues/2222) — open
- **kmip-backend** — KMIP client key backend for third-party network HSMs, sharing the escrow KMIP client — [SPEC](docs/SPEC.md#features) — open
- **kmip-server** — xkmsd serves KMIP TTLV over mTLS on the existing service layer — [SPEC](docs/SPEC.md#features) — open
- **media-signing** — multi-signer photo and video signing — [go-xkey/docs/roadmap/media.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/media.md) — open
- **piv-i** — PIV-I profiles on FIPS-validated hardware — [go-xkey/docs/roadmap/piv.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/piv.md) — open
- **browser-mode** — the GUI as a WebAuthn-authenticated web app — [go-xkey/docs/roadmap/web.md](https://github.com/automate-the-things/go-xkey/blob/main/docs/roadmap/web.md) — open

## Dependencies

- Up: go-qrdb v0.47.0-alpha (re-exported through `sdk/go`), go-enclave v0.8.0-alpha, go-luks2 v1.0.0-rc.4, go-quicraft v0.20.0, go-objstore v0.4.0-alpha, go-truststrap v0.6.0-alpha, go-frost v0.3.0-alpha, go-codec v1.4.0.
- Up, needed: go-qrdb verifiable log (#721/#722), `node.WithPeerAttestationGate`, per-tenant `spiffe://` verification, the configure-devices and endorse permissions and the endorse-01-enabled and EK-required settings.
- Down: go-quicbaas (SDK re-exports: [#1442](../../issues/1442), [#1480](../../issues/1480), [#1443](../../issues/1443)), trusted-firmware's xkms adapter ([#28](../../../trusted-firmware/issues/28)), xkey ([#1440](../../issues/1440)), xkey-android by wire; go-trusted-platform only through go-quicbaas.

### Standards watch

- draft-ietf-suit-manifest pinned at -38 and draft-ietf-suit-mti at -23, both in the RFC Editor's queue ([docs/references/suit/](docs/references/suit/README.md)); `pkg/selfdefence`.
- draft-ietf-rats-corim pinned at -11 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/attestation/refvalue`.
- draft-ietf-lamps-csr-attestation pinned at -29 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/ca`, `pkg/acme`.
- draft-ietf-acme-device-attest pinned at -10 ([docs/references/rats/](docs/references/rats/README.md)); `pkg/acme/challenges/device-attest-01`.
