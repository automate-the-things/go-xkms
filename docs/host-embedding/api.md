# Host Embedding — API

> **Status: NORMATIVE** · Feature: `host-embedding` · Repo: `go-xkms` · Last verified: 2026-12-29

Host embedding adds no wire endpoints. It makes the existing xkms surfaces
answer on a host that mounts the `xkms` ServiceModule:

| Surface | REST | gRPC (`xkms.v1.KeystoreService`) | Enabled by |
|---|---|---|---|
| Password Manager | `/api/v1/passwords/*`, `/api/v1/password-vault*` | `Password*` | `WithQRDBClient` (+ `WithTenantStores` for tenant stores) |
| SSH | `/xkms/v1/ssh/*` | `SSH*` | `WithQRDBClient` |
| Certificate Authority | `/api/v1/ca/*` | `GetCACertificate`, `SignCSR`, … | `WithCA` + `WithQRDBClient` |
| Platform sealed secrets | `/api/v1/platform/*` | `SealStore*` | `WithPlatformSealer` + `WithQRDBClient` |
| TPM policies | `/api/v1/tpm/*`, `/api/v1/tenants/{id}/tpm*`, `/api/v1/keys/{id}/tpm-policy` | `TPMPolicy*`, `TPMObjectPolicy`, `*TenantTPMMode`, `TenantVTPM*` | a `tpm2` backend in the XKMSService + `WithQRDBClient` (`WithVTPM` for vtpm mode) |
| Backend credentials | `/api/v1/credentials/*` | `GetCredentialStrategy` | always (`manual`), `WithCredentialStrategy` |
| PIN management | `/api/v1/pin/*` (`pin:read` to verify or read lockout, `pin:write` to set, change or reset) | `*PIN`, `GetLockoutStatus`, `ResetLockout` | `WithPINBackend` |

Authorization is unchanged: each route and RPC carries its `resource:action`
permission and is enforced by the host's qrdb authorizer. Platform-scoped
surfaces (platform store, tenant TPM modes, PIN management) refuse
tenant-scoped callers.

Status codes on a self-built module:

- **503** until the host's XKMSService is composed, and for a feature whose
  subsystem is reached only through the service and is off ("not configured").
- **501** for a route whose handler family is not mounted (e.g. the CA without
  `WithCA`, passwords without storage).

## Go SDK

```go
import (
    qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
    xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

module, err := xkmssdk.NewServiceModule(resolveXKMSService,
    xkmssdk.WithServiceModuleQRDBClient(func() *qrdbsdk.Client { return node.Client() }),
    xkmssdk.WithServiceModuleBarrierRegistry(func() *qrdbsdk.BarrierRegistry { return node.BarrierRegistry() }),
    xkmssdk.WithServiceModuleTenantStores(func() qrdbsdk.TenantStoreResolver { return node.Services().StoreResolver }),
    xkmssdk.WithServiceModulePINBackend(pinBackend),
    xkmssdk.WithServiceModuleCA(caConfig),               // *xkmssdk.TrustedCAMultiIdentityConfig
    xkmssdk.WithServiceModulePlatformSealer("tpm2", tpmSealer),
    xkmssdk.WithServiceModuleVTPM(vtpmConfig),          // *xkmssdk.TPMVTPMConfig; optional
)
serverOpts = append(serverOpts, qrdbsdk.WithModule(module))
```

### Secrets

A host that starts the node with `sdk/go/hostnode` stores its secrets in the
node's credential store through `Secrets()`:

```go
node, err := hostnode.Start(cfg)
// ...
ctx = qrdbsdk.WithIdentity(qrdbsdk.ContextWithTenant(ctx, caller.TenantID), caller)
secrets := node.Secrets()
if secrets == nil {
    return errors.New("the datastore is remote: this process has no secrets service")
}
if err := secrets.CredentialStore(ctx, "db-password", value); err != nil {
    return err
}

buf, err := secrets.CredentialRetrieveBuffer(ctx, "db-password") // *xkmssdk.SecretsBuffer
if err != nil {
    return err
}
defer buf.Destroy()
return buf.WithBytes(func(value []byte) error { return connect(value) })
```

The context names the caller: its tenant picks the store, and go-qrdb checks
its identity. A call without an identity, with an identity of another tenant,
or without the `credentials:*` permission of the verb is refused. A tenant
that has no barrier of its own has no store, and go-qrdb's error says so. A
name that starts with `xkms-backend.` or `xkms-internal.` is a record of the
server and not a secret: every call that names one is refused, and lists leave
them out. The Go names are in
[`../platform-secrets/api.md`](../platform-secrets/api.md#the-secrets-service-in-go).

### SDK packages for a host

| Package | Purpose | Constructors and main types |
|---|---|---|
| `sdk/go/api/rest` | The REST server | `NewServer`, `Config` |
| `sdk/go/api/grpc` | The gRPC service and its tenant interceptors | `NewService`, `TenantUnaryInterceptor`, `TenantStreamInterceptor`, `WithLocalTrust` |
| `sdk/go/transport/embedded` | A client over an in-process service | `New`, `NewWithConfig`, `NewWithService`, `Transport` |
| `sdk/go/transport/{grpc,mcp,quic,rest,unix,usb}` | A client over one transport | `New`, `NewWithConfig`, `Transport` |
| `sdk/go/backend/software` | The software key backend | `NewBackend`, `Config` |
| `sdk/go/fsutil` | Writes secret files: keeps the mode, follows no symlink, leaves no partial file | `WriteFileAtomic`, `CreateExclusive` |
| `sdk/go/urlsafety` | Checks a URL before it goes to a browser or the system opener | `ValidateLaunchURL` |

### Consumer re-exports

A host imports go-xkms through `sdk/go` only. The symbols go-quicbaas
used from internal packages are aliases there (SPEC row
`sdk-consumer-exports`):

- keyversion: `KeyVersionBaseKeyID`, `KeyVersionCheckKeyID`,
  `KeyVersionImplicit`, `KeyVersionIsReserved`, `KeyVersionTenantSegment`,
  `ErrKeyVersionNilRecord`, `KeyVersionInvalidVersionError`,
  `KeyVersionInvalidRecordKeyError` (`sdk/go/keyversion.go`).
- webauthn: `WebAuthnUserStore`, `WebAuthnUserIDFromHandle`,
  `ErrWebAuthnCredentialNotFound`, `IsWebAuthnUserNotFound`,
  `IsWebAuthnCredentialNotFound`; webauthn/http: `WebAuthnAuthResponse`,
  `WebAuthnBeginLoginRequest`, `WebAuthnErrorResponse`,
  `WebAuthnHeaderSessionID`, `WebAuthnErrorCode*`, `WebAuthnMountChi`,
  `WebAuthnMountMux` (takes a gorilla/mux `*mux.Router`),
  `WebAuthnMountStdlib`, `WebAuthnRouteEntry` (`sdk/go/webauthn.go`).
- ssh/scope: `SSHKind`, `SSHKindKeys`, `SSHKindKnownHosts`,
  `SSHKindAuthorizedKeys`, `SSHBuildKeyID`, `SSHValidateFilter`,
  `SSHScopeInvalidError`, `SSHKindInvalidError`, `SSHKeyIDMalformedError`
  (`sdk/go/ssh.go`).
- tpm2: `PCRBank`, `Quote`, `ParsePCRBankAlgID`, `ParsePCRBankCryptoHash`,
  `PCRDigestSize` (`sdk/go/tpm.go`).
- acme entities (`sdk/go/acme`): `TenantSettings`, `TenantRootCA`,
  `TenantIntermediateCA`, `SigningCAInfo`, `EABDeviceInfo`,
  `ExternalAccountBindingJWS`, `ExternalAccountBindingProtectedHeader`,
  `SubProblem`, `InvalidSerialError`, `NormalizeSerial`, `StringToEntityID`,
  `AUTHORIZATION_INDEX_URL` and the `TenantStatus*`, `CA*`, `SigningCAType*`
  and `EAB*` constants (`sdk/go/acme/acme_entities.go`).

The host's request chain around the node uses the same xkms pieces xkmsd
uses (see [engineering.md](engineering.md#host-request-chain-sdkgo)):

```go
live := xkmssdk.NewLiveAuthenticator(hostTokenAuthenticator) // an xkmssdk.Authenticator
nodeOpts = append(nodeOpts, node.WithAuthenticators(xkmssdk.NewQRDBBearerAuthenticator(live)))

limiter := xkmssdk.NewIPRateLimiter(&xkmssdk.IPRateLimitConfig{Enabled: true, RequestsPerMinute: 600})
defer limiter.Stop()
proxies, err := xkmssdk.ParseTrustedProxies([]string{"10.0.0.0/8"})
handler = xkmssdk.CorrelationMiddleware()(xkmssdk.IPRateLimitMiddleware(limiter, proxies)(handler))
```
