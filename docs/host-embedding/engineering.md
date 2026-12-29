# Host Embedding — Engineering

> **Status: NORMATIVE** · Feature: `host-embedding` · Repo: `go-xkms` · Last verified: 2026-10-12

## Exported surface

### `pkg/compose`

| Symbol | Purpose |
|---|---|
| `Deps` | What a host supplies to `Build`. Only `Service` is required. |
| `Build(ctx, Deps) (*Stores, error)` | Composes every feature `Deps` has the dependencies for. Fails only on a nil `Service` (`*NilServiceError`). |
| `Stores` / `(*Stores).Wire(svc)` | The composed stores; `Wire` publishes the non-nil ones into an `*xkms.XKMSService`. |
| `BuildPasswordStore`, `BuildTenantPasswordManager`, `BuildPlatformStore`, `BuildCredentialService`, `BuildSSHClient`, `BuildCA`, `BuildTPMPolicyService`, `BuildKeyVersionStore`, `BuildKeyMigrationStore`, `BuildKeyPolicyStore`, `BuildTrustRootStore`, `BuildCryptoPolicyStore`, `BuildDeviceRegistry`, `BuildAttestationAppraiser`, `BuildOIDCCredentialService`, `BuildInviteStore` | One builder per store; xkmsd calls them directly. |
| `StorageFactory`, `BackendLookup`, `PlatformSealer`, `CAParams` | Builder inputs. |
| `Feature` + `Feature*` constants | Feature names used in errors and logs. |
| `Storage*` constants | Persisted store names (`platform-store`, `ca-serials`, `ca-revocations`, `invites`). Renaming one orphans data. |

### `pkg/apimodule` options and their SDK re-exports (`sdk/go/apimodule.go`)

| Option | SDK name | Enables |
|---|---|---|
| `WithQRDBClient(func() *qrdbsdk.Client)` | `WithServiceModuleQRDBClient` | Storage for every store (host KV under `xkms/`); the WebAuthn and mTLS/PIV login plane. While the resolver answers nil, from the module's first use, every transport the module composes itself refuses its calls (REST: 503 "still composing"; gRPC: `Unavailable`, MCP: a tool error, both "the host's datastore is still starting") and the service refuses what a crypto policy could govern; a host without a qrdb client leaves the option out |
| `WithBarrierRegistry(func() *qrdbsdk.BarrierRegistry)` | `WithServiceModuleBarrierRegistry` | The `barrier` credential strategy |
| `WithTenantStores(func() qrdbsdk.TenantStoreResolver)` | `WithServiceModuleTenantStores` | Per-tenant Password Manager stores: each tenant's entries in that tenant's go-qrdb system database, behind its barrier |
| `WithPINBackend(qrdbsdk.PINBackend)` | `WithServiceModulePINBackend` | PIN management: the `/api/v1/pin/*` routes and the PIN RPCs. Password Manager sessions do not use it |
| `WithPlatformSealer(strategy string, types.Sealer)` | `WithServiceModulePlatformSealer` | The platform sealed-secret store (`/api/v1/platform/*`) |
| `WithCredentialStrategy(string)` | `WithServiceModuleCredentialStrategy` | The credential service's seal strategy (default `manual`) |
| `WithCA(*ca.MultiIdentityCAConfig)` | `WithServiceModuleCA` (takes `TrustedCAMultiIdentityConfig`) | The CA (`/api/v1/ca/*` and the CA RPCs) |
| `WithCertUserService(func() auth.CertUserResolver)` | `WithServiceModuleCertUserService` (`ServiceModuleCertUserResolver`) | The certificate user lookup of `POST /api/v1/auth/login/piv` on the host node's own User service; without it the lookup uses the host's go-qrdb client. No other route uses it |
| `WithVTPM(*vtpm.Config)` | `WithServiceModuleVTPM` (`TPMVTPMConfig`) | vtpm mode for the TPM policy service, which a self-built module composes whenever its XKMSService has a `tpm2` backend (`/api/v1/tpm/*`) |
| `WithSSHClient(SSHClientResolver)` | `WithServiceModuleSSHClient` | The SSH client of the gRPC SSH RPCs, read at first gRPC use. Default: the client a self-built module composes from its storage. When set, it replaces that client on gRPC; if it returns nil, the SSH RPCs answer `Unavailable` |
| `WithServiceContext(qrdbstorage.CallContext)` | `WithServiceModuleServiceContext` | The context for the module's datastore, WebAuthn and token-store calls on the host's go-qrdb client. Default: the caller's context. A node that enforces authentication refuses the module's storage without it (`qrdbsdk.ErrUnauthenticated`) |
| `WithCeremonyUserService(func() auth.CeremonyUserService)` | `WithServiceModuleCeremonyUserService` | The node's user service for tenant relying parties, token refresh and invitation redemption, confined to the tenant. Default: none. A node that enforces authentication then refuses tenant login |
| `WithWebAuthnConfig(*config.WebAuthnConfig)` | `WithServiceModuleWebAuthn` | The WebAuthn relying party and its routes. Default: off. Needs `WithQRDBClient`. If the service cannot be built, the error is logged and the routes stay unmounted; if the tenant router cannot be built, every module route answers 503 |
| `WithPasswordVaultRelyingParty(string)` | `WithServiceModulePasswordVaultRelyingParty` | The relying party ID for password-vault passkeys. Default: the `RPID` of `WithWebAuthnConfig`. With neither, passkey factors are unavailable (`staticpw.ErrVaultPasskeyUnavailable`) |
| `WithWebAuthnCredentialStoreDecorator(rest.WebAuthnCredentialStoreDecorator)` | `WithServiceModuleWebAuthnCredentialStoreDecorator` | Wraps the WebAuthn credential store. Default: the go-qrdb store unchanged. Needs `WithWebAuthnConfig` and `WithQRDBClient`. A decorator that returns nil fails with `rest.ErrWebAuthnCredentialStoreDecoratorNil`: the error is logged and the WebAuthn routes stay unmounted |
| `WithSessionOptions(*rest.SessionOptions)` | `WithServiceModuleSession` | Session signing key, issuer, audience, token lifetimes and login rate. Defaults: key `xkms-jwt-signing`, access 15 minutes, refresh 8 hours, 10 login or refresh attempts per minute per client. Needs a default backend in the XKMSService; without one the session and login routes stay unmounted |
| `WithPIVLogin(*rest.PIVLoginOptions)` | `WithServiceModulePIVLogin` | Client-certificate login at `POST /api/v1/auth/login/piv`. Default: off; `Enabled` must be true. Needs `WithQRDBClient`. With neither `AttestationRoots` nor `AllowUnattested`, every login is refused. Setting both, with `Enabled`, fails the REST build (`rest.ErrPIVLoginUnattestedWithAnchors`) and module routes answer 503. Set `TrustDomain` in production |
| `WithCORS(*rest.CORSOptions)` | none | Cross-origin policy for the module's REST routes, not the web UI. Default: no CORS headers and no `OPTIONS` routes. `NewModule` returns `rest.ErrInvalidCORSOrigin` for `*` or a malformed origin. `MaxAgeSeconds` defaults to 3600 |
| `WithCAIssuanceLog(ca.IssuanceLog)` | none | The transparency log of the CA from `WithCA`: each certificate is logged before it is stored or returned, and a failed append refuses issuance. Default: none; the CA issues without a log entry and logs a warning |
| `WithRESTServer(RESTResolver)` | none | Serves a REST server the host built. Default: the module builds its own. When set, the module composes no stores, so the options that feed the self-built surface have no effect on it. Routes answer 503 while the resolver returns nil |
| `WithMCPServer(MCPResolver)` | none | Registers the public health and algorithm methods as MCP tools. Default: the module hand-registers no tool. The tools go-qrdb derives from the gRPC methods do not depend on it |
| `WithWebUI(uiPrefix string, redirectRoot bool)` | none | Mounts the web UI of the `WithRESTServer` server as public routes under `uiPrefix`; `redirectRoot` redirects `GET /` there. Default: not mounted. Answers 404 when the server has no UI, as a self-built one has none |
| `WithAttestedCallerGate(peergate.GatePolicy)` | `WithAttestedCallerGate` | The attested-caller gate; the host installs `(*Module).PeerAttestationGate()` on its node. Default: none. Needs `WithQRDBClient`, else `NewModule` returns `AttestedCallerClientError` |

`(*Module).HostStores() *compose.Stores` (SDK: `ServiceModuleHostStores`)
returns the composition after first use; `Disabled` holds the typed reasons
(`ServiceModuleFeatureDisabledError`, `ServiceModuleFeatureBuildError`).

### Host request chain (`sdk/go`)

A host that embeds a go-qrdb node and mounts xkms surfaces on it inherits
qrdb's authentication and tenant chain, and adds these xkms pieces around it
instead of writing its own:

| SDK name | Canonical symbol | Role |
|---|---|---|
| `NewQRDBBearerAuthenticator(AuthenticatorSource)`, `QRDBBearerAuthenticator`, `AuthenticatorSource`, `ErrBearerNotAccepted` | `pkg/auth` (`qrdb_bearer.go`) | Register with the node's `WithAuthenticators` so the node's transports accept the host's session tokens. Declines a request with no bearer token (`qrdbsdk.ErrUnauthenticated`, the next authenticator decides); refuses one when its source holds no authenticator or the no-op one; reports its login method as unobservable, because the token's issuer enforced the account's permitted-method policy at login. xkmsd registers it over its `LiveAuthenticator` (`pkg/server/qrdb_node.go`). |
| `Authenticator`, `LiveAuthenticator`, `NewLiveAuthenticator` | `pkg/auth` | The source a bearer bridge reads, once per request; a reload applies to the next request. A host with a fixed authenticator wraps it in `NewLiveAuthenticator`. |
| `NewIPRateLimiter`, `IPRateLimiter`, `IPRateLimitConfig`, `IPRateLimitCapacityError`, `IPRateLimitDefaultMaxClients`, `IPRateLimitMiddleware`, `IPRateLimitUnaryServerInterceptor`, `IPRateLimitStreamServerInterceptor`, `IPRateLimitKey` | `pkg/ratelimit` | The pre-authentication per-client limiter: HTTP 429 / gRPC `ResourceExhausted`, a bounded client table that fails closed when full, IPv6 clients bucketed on their /64 on every transport. |
| `ParseTrustedProxies`, `TrustedProxies`, `InvalidTrustedProxyError` | `pkg/ratelimit` (`clientip.go`) | The client IP: `X-Forwarded-For` is believed only from a configured proxy network. |
| `CorrelationMiddleware`, `CorrelationUnaryServerInterceptor`, `CorrelationStreamServerInterceptor`, `WithCorrelationID`, `CorrelationIDFromContext`, `NewCorrelationID`, `CorrelationIDOrNew`, `Correlation*Header`/`Key` constants | `pkg/correlation` | One correlation ID per request, read from `X-Correlation-ID`/`X-Request-ID` (or the gRPC metadata keys), generated when absent, echoed to the client. The same middleware xkmsd's REST router and gRPC server install. |
| `ScopePrincipal`, `ScopeTarget`, `ScopePrincipalOf`, … | `pkg/scope` | The object ownership rule; see [multi-tenancy/engineering.md](../multi-tenancy/engineering.md#ownership-scopes--pkgscope). An absent identity fails closed. |

The per-identity tenant-barrier gate (`pkg/api/tenantgate`) is not exported:
tenant barriers are go-qrdb's, and that gate belongs in qrdb's middleware.

**Correlation IDs.** A generated ID is a random UUID
(`pkg/correlation/correlation.go:66`). xkmsd installs the HTTP middleware
ahead of request logging (`pkg/api/rest/server.go:527`) and the gRPC
interceptors first in the chain, ahead of rate limiting and authentication
(`pkg/api/grpc/server.go:118`). A gRPC metadata key present with an empty
value counts as absent (`pkg/correlation/middleware.go:74`); a failure to set
the response header is logged as a warning and does not fail the call
(`middleware.go:53`). The MCP tool path carries no correlation field of its
own; when its context holds an ID, a withheld internal error is logged with it
as `request_id` (`pkg/api/mcp/module_support.go:141`).

### Unified-server registration

xkmsd registers the same module on its own embedded node
(`qrdbsdk.WithModule`, `pkg/server/qrdb_node.go:269`). Each surface late-binds,
so registration can run before the XKMSService exists:

- **gRPC.** `RegisterGRPC` attaches the whole `KeystoreService`
  (`pkg/apimodule/module.go:556`). Every RPC answers `codes.Unavailable` until
  the resolver yields a service (`module.go:590`) and, on a module that
  composes its own stores, until the `WithQRDBClient` resolver yields the
  qrdb client (`module.go:596`). Per-RPC authorization is qrdb's interceptor
  enforcing each RPC's `(qrdb.v1.permission)` option. Every RPC carries one,
  so `PublicGRPCMethods` admits none (`module.go:570`).
- **HTTP.** `RegisterHTTP` registers the `rest.Routes()` table
  (`pkg/apimodule/module_http.go:89`), except the host's own `/health`. Public
  routes use `HandlePublic`, session routes use the identity-gated sentinel
  (`qrdbsdk.PermissionIdentityGated`, `:29`), and every other route uses its
  `resource:action` permission (`:134-142`). Until the REST wiring composes,
  every route answers 503; a route whose subsystem is not configured answers
  501 (`:75-79`). The embedded web UI registers as public prefix routes
  (`:147-150`).
- **MCP.** go-qrdb derives one tool from each gRPC method, named
  `xkms_v1_KeystoreService_<Rpc>` and authorized by the RPC's permission.
  `RegisterMCP` adds a tool for each public JSON-RPC method only, health and
  algorithm discovery (`pkg/apimodule/module_mcp.go:55`), and none for
  invitation redemption. Such a tool takes one optional `params_json`
  argument, the method's params verbatim. Its name is `xkms_` plus the method
  with dots as underscores (`pkg/mcptool/client.go:85`). A call before the
  MCP wiring composes is a tool error.

On xkmsd the unified server's TLS certificate is the operator's
`cert_file`/`key_file` or, without them, a bootstrap certificate that
`upgradeUnifiedTLSCert` replaces once the CA composes
(`pkg/server/unified_tls.go:176`). The upgrade also widens the mTLS client-CA
pool to the configured `tls.ca_file`/`tls.client_cas` and the `xkmsd init`
ceremony root (`configuredClientCAs`, `pkg/server/tls_pool.go:86`) plus the
CA's own bundle (`unifiedClientCAPool`, `unified_tls.go:241`), so a client
anchored by either stays accepted (go-xkms#794).

### Self-built REST surface audit (`pkg/api/rest`)

`HostConfig.AuditLogger` (`qrdbsdk.NodeAuditLogger`, `host.go:925`) is the
audit sink of the surface `NewHostServer` builds. It goes into the server's
`Config.AuditLogger` (`host.go:973`) and the WebAuthn relying party
(`host.go:1074`), as xkmsd wires its own. Each login, allowed or refused, then
records one `audit.Event`: a refused PIV login carries action
`auth.login.piv`, outcome `deny` and `Details["reason"]`, for example
`method not permitted`. Nil records nothing, as before (go-xkms#1618).

### Feature → dependency

The recorded reason reads `compose: <feature> is off: no <missing> was supplied`,
with the name from the last column.

| Feature | Needs | `<missing>` |
|---|---|---|
| `passwords`, `ssh`, `key-versions`, `key-migrations`, `key-policies`, `trust-roots`, `crypto-policies`, `devices` | DAO factory | `DAO factory` |
| `tenant-passwords` | password store + tenant store resolver | `tenant store resolver` |
| `pin` | PIN backend | `PIN backend` |
| `platform-store` | storage + sealer | `storage` / `platform sealer` |
| `credentials` | strategy's store (`barrier` → registry, platform strategies → platform store) | `barrier registry` / `platform store` |
| `ca` | CA configuration + DAO factory + storage | `CA configuration` / `DAO factory` / `storage` |
| `tpm-policies` | TPM2 backend + DAO factory | `TPM2 backend` / `DAO factory` |
| `attestation-appraisal` | DAO factory + platform trust-root store | `DAO factory` / `platform trust-root store` |
| `oidc-credentials` | barrier registry + qrdb coordination | `barrier registry` / `qrdb coordination` |
| `invite` | storage | `storage` |

The PKCS#11 state store and the escrow registry are not built here. Only
`xkmsd` builds them (`pkg/server/server.go`).

## Invariants

- Composition runs **once** per module (`composeMu` + `atomic.Pointer`), for
  every transport. An absent XKMSService defers it, and so does a
  `WithQRDBClient` resolver that answers nil: the host's datastore is still
  starting, and calls are refused until the resolver answers a client. A host
  without a qrdb client leaves the option out.
- A nil barrier registry from its resolver means "not supplied", not "still
  starting": the feature is off, with its reason.
- `BuildCA` loads a persisted hierarchy and initializes one only on
  `ca.ErrCertificateNotFound`; any other load failure fails closed
  (go-xkms#793).
- The platform sealer must seal with nil `SealOptions` (it carries its own
  key, as the TPM and cloud sealers xkmsd builds do).
- TPM policies persist through the registry in `pkg/tpm2/policy`, over the
  host's DAO factory.
- Transports never call `xkms.Get()`. xkmsd's server builds its own
  service (`pkg/server/server.go:1647`) and injects it into every transport it
  starts. The SDK's embedded transport resolves the singleton
  (`sdk/go/embedded.go:144`).
- xkmsd behavior is unchanged: its stores are built at the same start-up
  points, from the same configuration, now through the `Build*` functions.

## Errors

| Type | When |
|---|---|
| `compose.FeatureDisabledError{Feature, Missing}` | A dependency was not supplied. Informational. |
| `compose.FeatureBuildError{Feature, Err}` | Construction failed with dependencies present. Unwraps. |
| `compose.NilDependencyError{Feature, Dependency}` | A `Build*` caller passed a nil required argument. |
| `compose.NilServiceError` | `Build` without an XKMSService. |
| `compose.CAOperationError{Operation, Err}` | A named CA construction step failed. Unwraps. |
| `compose.CANoIdentitiesError` | CA configuration with no identity. |
| `policy.StoreError{Op, Key, Err}` | TPM policy registry storage failure. Unwraps. |

## Tests

| Test | Proves |
|---|---|
| `pkg/apimodule/module_host_stores_test.go` `TestModule_HostMount_EveryStoreAnswers` | Mounted as a host mounts it, the Password Manager, SSH, CA, platform store, policy and credential routes serve real requests, and gRPC sees the same CA |
| `…MissingDependenciesAreTypedAndOff`, `…NoQRDBClientLeavesStoresOff` | Missing dependencies are typed, logged and answer 501/503, never a silent 404 |
| `pkg/compose/compose_test.go` | Every builder, its nil-input and storage-failure errors, CA reload, SSH backend resolution |
| `pkg/compose/compose_tpm_sim_test.go` | The TPM policy service composes over a simulator TPM2 backend and answers through the service |
| `pkg/api/rest/host_stores_test.go` | `NewHostServer` mounts store surfaces exactly from `HostConfig` |
| `pkg/api/rest/host_audit_test.go` | A host's `AuditLogger` records one deny event with the refusal reason for a PIV login its method policy refuses; a nil logger still answers that route |
| `sdk/go/apimodule_host_test.go` | The SDK re-exports configure the same composition |
| `pkg/auth/qrdb_bearer_test.go` | The bearer bridge admits a token its source verifies, follows a reload, declines a request with no bearer token, and admits nothing through the no-op authenticator, no authenticator or no source |
| `pkg/correlation/middleware_test.go`, `pkg/ratelimit/*_test.go` (`TestInterceptors_IPv6PeersShareTheirSlash64`) | The correlation middleware and interceptors; the limiter's /64 bucketing on gRPC and raw connections |
| `sdk/go/{qrdb_bearer,ratelimit,correlation,scope}_test.go` | The SDK names are the canonical symbols and keep their behavior |

Run them with the per-package targets: `make test-compose`,
`make test-apimodule`, `make coverage-compose`.
