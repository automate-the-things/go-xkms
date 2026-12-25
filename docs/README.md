# go-xkms Documentation

> **Status: REFERENCE** · Last verified: 2026-10-12
> Index of the documentation tree for go-xkms, the key management library and daemon built on go-qrdb. [SPEC.md](SPEC.md) is the contract.

## Feature documentation

[SPEC.md](SPEC.md) is the contract: every feature and its requirements. Each
feature below has a documentation folder: read the folder before reading the
code, and change the folder in the same commit that changes the behavior.

| Feature | What it covers |
|---------|----------------|
| [acme-issuance](acme-issuance/) | ACME RFC 8555 server and client, ARI, DNS-01/HTTP-01, TPM enrollment |
| [attestation-evidence](attestation-evidence/) | RFC 9334 evidence-level primitives: TPM2_Quote, AK and EK certificate chains, strict TCG crypto-agile event-log parsing and replay, TPM2_Certify and IAK/IDevID re-exports, and signed reference values (CoRIM), all in `sdk/go/evidence` |
| [attestation-verifier](attestation-verifier/) | The generic, backend-agnostic `pkg/attestation` API — chain/signature verification (`Verifier`) and per-format key-binding invariants (`VerifyInvariants`) — that gates CSR issuance on hardware provenance for any format, TPM2/PIV/Android included |
| [attested-peer](attested-peer/) | Is the other end of a connection a currently attested system? The quote→verdict primitive, IDevID/IAK credential validation, TLS channel binding, and the verifier, evidence cache and collector behind go-qrdb's attested-caller gate |
| [audit-log](audit-log/) | Tamper-evident audit records and their signing chain |
| [auth-factors](auth-factors/) | Factor composition, adapters, and the identity/key-domain split |
| [backend-credentials](backend-credentials/) | Backend secrets (PKCS#11 User PIN, cloud KMS and Vault secrets) under `credentials.seal_strategy`: the `pkg/server/credentials` service, `credential://` resolution at startup, and the `xkmsctl credential` / `/api/v1/credentials` / MCP `credentials.*` surface |
| [certificate-authority](certificate-authority/) | `TrustedCA` — cross-signed root pool, AIA import, DANE TLSA record building |
| [clustering](clustering/) | Embedding a go-qrdb clustered node behind the `raft` build tag: Raft config mapping, inter-node mTLS provisioning, not-leader redirects, the `xkmsctl cluster`/`rebalance` control plane, the read-only REST cluster status/membership surface for the web console, cluster CA key custody, and the enroll-01 join that names a configured member with its node URI |
| [crypto-backends](crypto-backends/) | The `Backend` contract, every software, hardware and cloud implementation, and the `WITH_*` toggles that compile each one in |
| [datastore](datastore/) | The single global, qrdb-backed datastore every xkms subsystem stores through: the `storage.Backend` interface, `datastore.engine` (memory/file/pebble) and `datastore.mode` (standalone/remote) configuration, and why there is no per-subsystem storage choice left |
| [dice-device-identity](dice-device-identity/) | DICE-based device identity with a hardware root of trust: the TCG DICE certificate extensions and UCCS claims (the UEID in either placement), their verification, and the `dice-idevid` issuance profile |
| [escrow](escrow/) | External key escrow (KMIP + xkms federation): the agent factory, daemon config, and service layer — reachable today only through the embedded Go SDK, pending an RBAC vocabulary decision for the network transports |
| [fido2-ctap2](fido2-ctap2/) | The canonical FIDO2 CTAP2 implementation |
| [frost-threshold-signing](frost-threshold-signing/) | RFC 9591 FROST threshold signing (`-tags frost`) — trusted-dealer keygen, the explicit round API, and why the CLI's local path and the REST/gRPC/MCP network surface are independent |
| [host-embedding](host-embedding/) | Mounting the `xkms` ServiceModule in a qrdb-embedding host: the host supplies dependencies (qrdb client, barrier registry, PIN backend, sealer, CA config, PCR reader), `pkg/compose` builds the Password Manager, SSH, CA, platform store, credential and policy stores through the same path as `xkmsd`, and the barrier routes stay the host's unless it opts in |
| [hsm-device-protocol](hsm-device-protocol/) | An HSM device as an ordinary xkmsd node: the existing service API over mTLS on a direct-attached or network link, the required client certificate mode, the linux/arm64 headless build, and the seams to trusted-imx95 and go-trusted-platform |
| [init-ceremony](init-ceremony/) | `xkmsd init` — the single-administrator bootstrap: CA artifacts, the node's first boot and the administrator's login factors |
| [key-management](key-management/) | Key lifecycle, key providers, symmetric and asymmetric operations |
| [luks](luks/) | The single LUKS implementation in the stack: FIPS-aware volume lifecycle (`Manager`/`Executor`, `LibExecutor` on `go-luks2`) and TPM 2.0 passphrase sealing (`TPMSealer`, configurable Platform-SRK/Shared-SRK parent). `xkey` consumes it through `sdk/go/luks`; its desktop-specific glue is documented separately in `go-xkey/docs/luks/` |
| [multi-tenancy](multi-tenancy/) | Per-tenant isolation, tenant barriers, tenant-scoped keys |
| [observability](observability/) | Prometheus instrumentation — operation counters/histograms, backend health, keys/certs totals, connection tracking |
| [oidc-credentials](oidc-credentials/) | Server-side OIDC credentials: named OAuth/OIDC logins on the tenant barrier, tenant-shared or personal, kept fresh by a leader-elected scheduler; rotating refresh tokens under a per-credential lock with compare-and-swap; device-flow and import logins; `GetAccessToken` by reference and the codex `chatgptAuthTokens` projection — alongside xkey's unchanged local OIDC on the shared `pkg/oidc` core |
| [password-vault](password-vault/) | Stored password credentials and their access modes |
| [pin-management](pin-management/) | The PIN service and its TPM 2.0 backend |
| [piv-smartcard](piv-smartcard/) | PIV slot operations as a factor and as a CLI/SDK verb |
| [pkcs11-backend](pkcs11-backend/) | `pkg/backend/pkcs11` — xkms as a PKCS#11 *client* consuming an HSM/token (`-tags pkcs11`), distinct from the provider module below |
| [pkcs11-provider-module](pkcs11-provider-module/) | The `pkcs11-module` cgo provider and its slot/token lifecycle |
| [platform-secrets](platform-secrets/) | Platform secret storage and resolution |
| [rbac](rbac/) | The `auth.Authorizer` seam over qrdb's identity plane: the xkms permission vocabulary, transport enforcement, and the built-in role model |
| [post-quantum](post-quantum/) | ML-KEM / ML-DSA key generation and use — the stdlib vs. CIRCL split, FIPS behavior, and the SLH-DSA/HSS/XMSS mechanisms the PKCS#11 module advertises but does not implement |
| [release-engineering](release-engineering/) | Cutting an -alpha release in two steps — `make release-alpha` prepares a pull request, `make release-tag` tags it once merged — the lockstep tag namespaces, the reciprocal `go.mod` pin edges, the exported-API growth gate |
| [sealing-and-barrier](sealing-and-barrier/) | Hardware and cloud seal strategies contributed to the qrdb barrier, and the pre-barrier store holding the TPM-sealed PKCS#11 PIN |
| [sign-server](sign-server/) | Embeddable, node-local, sign-only xkms server (`pkg/signserver`, `sdk/go/signserver`): an exclusive SO_PEERCRED unix socket a remote-mode PKCS#11 module signs through, with only named keys exposed, and CGO-free key provisioning under the CKA_LABEL/CKA_ID the module exposes |
| [signing](signing/) | The embedded SDK's `Sign`/`Verify` — persisted per-blob checksums (`SignOptions.BlobCN`, `VerifyOpts.IntegrityCheck`) shared by every backend |
| [ssh-agent-sessions](ssh-agent-sessions/) | Serving an xkms-held key over an ephemeral SSH agent socket with no connection target — git commit signing, `ssh-keygen -Y sign` |
| [ssh-keys](ssh-keys/) | SSH keys (software or backend-backed), host-key pins, and authorized_keys entries — key lifecycle, `pkg/ssh/keys`/`known_hosts`/`authorized`, and the REST/gRPC/MCP/CLI surface over them |
| [ssh-sessions](ssh-sessions/) | Opening an outbound SSH connection: the interactive console (embedded-only), non-interactive `Run`/upload sessions (every SDK transport, by composing the `ssh-keys` sign/known-hosts endpoints), launching the system `ssh` client, connection profiles, session history, and local `ssh_config`/agent discovery — `pkg/ssh/{console,connect,session,sessions,profile,local}` |
| [symmetric-aead](symmetric-aead/) | AES-GCM / ChaCha20-Poly1305 / AES-CBC / AES-ECB, the AEAD safety tracker, GCM nonce modes under FIPS |
| [tpm-policies](tpm-policies/) | Named, TPM-authorized policies (PolicyAuthorize + NV-counter revocation) shared by many keys and sealed objects, the key/policy registry, and per-tenant TPM modes (`none` / `shared` / `vtpm`) |
| [tpm2](tpm2/) | EK/SRK lifecycle, IDevID/LDevID, PCR policy, attestation, sealed objects |
| [trust-bootstrap](trust-bootstrap/) | The DANE / Noise / SPKI / Direct / Auto mode-dispatch library |
| [user-onboarding](user-onboarding/) | Administrator-issued account-activation invitations, redeemed through the WebAuthn/PIV ceremonies to enroll the first credential (go-xkms#1294 part B) |
| [web-console](web-console/) | The Svelte SPA console served by `xkmsd` at `/ui/` and by the `xkms-console` Wails desktop shell (remote and standalone loopback modes) — distinct from the xkey GUI |
| [webauthn](webauthn/) | The canonical WebAuthn relying party |
| [xkmsd-configuration](xkmsd-configuration/) | How the daemon resolves its configuration: defaults, file, `XKMS_*` environment, flags, and the listeners that consume the result |

xkey has its own feature folders under [go-xkey/docs/](https://github.com/automate-the-things/go-xkey/tree/main/docs).

Two files are worth reading before the rest, because the other folders
cross-reference them instead of repeating them:

- [`key-management/api.md`](key-management/api.md) §"How the six transports are
  shaped" — the transport model every other `api.md` assumes, plus the
  as-shipped port-conflict table.
- [`key-management/cli.md`](key-management/cli.md) §"Global flags" — the
  `xkmsctl` flags every command group inherits.

## Upgrading

Steps for a release with a **BREAKING** changelog entry. Each links the
feature folder that holds the full migration note.

- **tpm-policies: live PCR re-capture removed** (#2184). A policy with a pcr
  condition is updated one branch at a time from a signed CoRIM, and
  `Service.UpdatePolicy` is gone: configure the reference signer, then replace
  `tpm policy update <name>` with `--branch` and `--reference-values`, and
  `UpdatePolicy` with `UpdateBranch` or `ReapprovePolicy`. See
  [tpm-policies/user.md](tpm-policies/user.md#migrating-from-live-re-capture).
- **crypto: SP 800-108 labels on the ECDH path** run the SP 800-108
  construction, not HKDF. Before the upgrade, re-derive each key obtained from
  `DeriveKeyECDH` with `KDFAlgorithm` `SP800-108-COUNTER` or
  `SP800-108-FEEDBACK`, and re-wrap the data encrypted under it. xkms keeps no
  copy of these keys. See
  [crypto/engineering.md](crypto/engineering.md#sp-800-108-labels).
- **fido2-ctap2: one `hmac-secret` derivation.** `--legacy-hmac-derivation` is
  gone. Re-enrol each volume keyed with it. See
  [fido2-ctap2/user.md](fido2-ctap2/user.md).
- **webauthn: the login key is `email`.** Rename the `username` key to `email`
  in the bodies of `BeginRegistrationRequest`, `BeginAuthenticationRequest` and
  `FinishAuthenticationRequest`; `username` is ignored. See
  [webauthn/api.md](webauthn/api.md).

## Cross-cutting documentation, not features

[`architecture/`](architecture/), [`configuration/`](configuration/),
[`deployment/`](deployment/), [`development/`](development/),
[`testing/`](testing/), [`fips/`](fips/),
[`crypto/`](crypto/engineering.md) — cross-cutting design,
build, operational and contributor documentation, not features.

**Roadmaps stay out of feature folders.** Feature folders document what *is*.
The one roadmap is the repository-root [ROADMAP.md](../ROADMAP.md).

## Documentation Structure

### [Architecture](architecture/)
Core architectural concepts, design patterns, and technical specifications:
- [Overview](architecture/architecture.md) - System architecture and design philosophy
- [API Specifications](architecture/api.md) - API design and interface contracts
- [RBAC](rbac/architecture.md) - Role-based access control

### [Backends](crypto-backends/)
The `Backend` contract, the capability matrix and each backend's configuration:
- **All backends**: [Crypto Backends](crypto-backends/) (software, PKCS#8, cloud KMS, Vault — [per-backend configuration](crypto-backends/engineering.md#per-backend-configuration))
- **Hardware**: [TPM 2.0](tpm2/), [PKCS#11](pkcs11-backend/) (including Nitrokey HSM)
- **Quantum**: [Post-Quantum Cryptography](post-quantum/)

### [Configuration](configuration/)
Configuration guides for various components:
- [Server configuration keys](configuration/api.md) - Types, defaults, limits and environment variables
- [Build toggles](crypto-backends/engineering.md#build-toggles) - Build tags and compilation options
- [TPM2 Session Encryption](tpm2/engineering.md#bus-protection) - TPM session security

### [Trust Bootstrap](trust-bootstrap/)
- [Engineering](trust-bootstrap/engineering.md) - `pkg/trust/bootstrap` modes and `Fetch`, the `pkg/trust/resolver` scope chain, the Noise bootstrap listener's configuration

### [Init](init-ceremony/)
First-boot server initialization ceremony.
Backend credential seal strategies: [backend-credentials](backend-credentials/).

### [Auth factors](auth-factors/)
- [Architecture](auth-factors/architecture.md) - Identity (qrdb) vs key-domain (xkms) split, factor registration

### [WebAuthn](webauthn/)
- [Architecture](webauthn/architecture.md) - Canonical RP implementation consumed by every binary in the stack via the QuicBaaS SDK re-export
- [Engineering](webauthn/engineering.md) - Exported surface, ceremony invariants, the headless client used by `xkmsctl` and tests

### [PIN](pin-management/)
- [Engineering](pin-management/engineering.md) - backend selection (`pkg/pinselect`), the TPM2 backend (`pkg/pintpm2`) and the Platform SRK

### [Sealing and Barrier](sealing-and-barrier/)
- [Architecture](sealing-and-barrier/architecture.md) - qrdb owns the barrier and StrategyRegistry; xkms owns every hardware/cloud strategy

### [Usage](https://github.com/automate-the-things/go-xkey/tree/main/docs/usage)
CLI usage guides and tutorials are in [go-xkey/docs/usage/](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/README.md).

### [xKey Application](https://github.com/automate-the-things/go-xkey/tree/main/docs)
xKey is the desktop GUI and CLI application built on go-xkms. All xKey documentation (setup wizard, auto-unseal, FIDO2 daemon, enterprise mode, password management, etc.) lives in [go-xkey/docs/](https://github.com/automate-the-things/go-xkey/blob/main/docs/README.md).

### [Testing](testing/)
Testing documentation and best practices:
- [Integration Tests](testing/engineering.md#integration-test-suites) - End-to-end testing guide
- [Docker Testing](testing/engineering.md#docker-integration-testing-guide) - Isolated test environments

### [Deployment](deployment/)
Deployment guides and production configurations:
- [Backup and upgrade](backup-and-upgrade/user.md) - What exists today, and where a node keeps its state
- [Docker Deployment](deployment/engineering.md) - Complete Docker deployment guide
- [Docker Quick Start](deployment/user.md#docker-quick-start) - Build, provision, start and unseal the server image

### Sealed storage and credentials
Encrypted-at-rest storage and credential management:
- [Sealed value decorator](sealing-and-barrier/engineering.md) - `pkg/storage/sealed`, transparent value encryption via `types.Sealer`
- [Platform Secrets](platform-secrets/architecture.md) - Named-secret store over a sealed backend
- [Password Vault](password-vault/architecture.md) - Password manager with per-user vaults and tenant sharing

### [FIPS 140](fips/)
FIPS compliance and algorithm selection:
- [FIPS Strategy](fips/engineering.md) - crypto/fips140.Enabled mode detection, build provenance, KDF selection, and PasswordHasher

### [Development](development/)
Development and contributor documentation.

## Quick Start

The simplest way to get started is with `AutoInitialize`, which discovers all compiled-in backends and sets them up automatically:

```go
import (
    "context"
    "crypto/elliptic"
    "crypto/x509"
    "fmt"
    "log"

    "github.com/jeremyhahn/go-xkms/pkg/types"
    "github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func main() {
    ctx := context.Background()

    // See what backends are compiled in
    fmt.Println("Available backends:", xkms.SupportedBackends())

    // Auto-initialize all compiled-in backends with defaults
    if err := xkms.AutoInitialize(nil); err != nil {
        log.Fatal(err)
    }
    defer xkms.Close()

    // Generate a key using the service API
    key, err := xkms.GenerateKey(ctx, &types.KeyAttributes{
        CN:           "my-signing-key",
        StoreType:    types.BackendType("software"),
        KeyAlgorithm: x509.ECDSA,
        ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
    })
    if err != nil {
        log.Fatal(err)
    }

    // Sign data
    sig, err := xkms.Sign(ctx, "software:::my-signing-key", []byte("hello"), nil)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Printf("Signature: %x\n", sig)
}
```

For client/server deployments, use the Go SDK:

```go
import xkms "github.com/jeremyhahn/go-xkms/sdk/go"

client, _ := xkms.NewFromURL("https://localhost:8443")
defer client.Close()
client.Connect(ctx)

resp, _ := client.GenerateKey(ctx, &xkms.GenerateKeyRequest{
    KeyID:   "my-key",
    Backend: "software",
    KeyType: "EC",
    Curve:   "P-256",
})
```

See the [Getting Started](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md) guide for all initialization patterns.

## Key Features

- **Unified Interface**: Single API across all backends
- **Auto-Discovery**: Registry auto-discovers compiled-in backends at startup
- **Multiple Backends**: Support for file, HSM, TPM, and cloud storage
- **Key Types**: RSA, ECDSA, Ed25519, AES
- **Standards Compliant**: PKCS#8, PKCS#11, TPM 2.0, JWK, JWT
- **Certificate Management**: X.509 certificate lifecycle management
- **High Performance**: Lock-free algorithms, optimized for low latency
- **Type Safe**: No pointer magic or unsafe operations
- **Well Tested**: 90%+ code coverage with meaningful tests

## Examples

See the `examples/` directory for complete working examples:

- `examples/basic/` - Basic key operations
- `examples/certificates/` - Certificate management
- `examples/signing/` - Digital signatures
- `examples/symmetric-encryption/` - Symmetric encryption
- `examples/tls/` - TLS client and server
- `examples/advanced/` - Advanced patterns

## Building

```bash
# Build with all backends
make build

# Build with specific backends
go build -tags="pkcs11 tpm2" ./...

# Run tests
make test

# Run integration tests
make integration-test
```

## Contributing

There is no `CONTRIBUTING.md` yet. The contribution guidelines currently live in
the [Contributing section of the root README](../README.md#contributing), and the
development conventions are in [Development Documentation](development/README.md).

## License

Copyright (c) 2025 Jeremy Hahn. Licensed under the AGPL-3.0 License.
