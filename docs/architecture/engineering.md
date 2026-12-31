# Go-xKMS Architecture — Engineering

> **Status: REFERENCE** · Feature: `architecture` · Repo: `go-xkms` · Last verified: 2026-12-27
> The developer cheat sheet (binaries, ports, API surfaces, configuration skeleton) and the `pkg/auth` authenticator seam. [xkmsd-configuration](../xkmsd-configuration/engineering.md) is normative for configuration keys; [rbac](../rbac/engineering.md) is normative for authorization.

This page holds the quick reference and the authentication adapter framework.

## Quick reference

> One-page developer cheat sheet; [xkmsd-configuration](../xkmsd-configuration/engineering.md) is normative for configuration keys.

### Binaries

| Binary | Purpose | Flags |
|---|---|---|
| `xkmsd` | Server | `-config`/`-c` (default `/etc/xkms/xkmsd.yaml`), `-daemon`/`-d`, `-pid-file`, `-version` (`cmd/xkmsd/main.go:129-135`), `-host`, `-rest-http3` (`cmd/xkmsd/flags.go:34-41`). `XKMS_CONFIG` overrides `-config`. Subcommands: `init`, `seal-pkcs11-pin`, `seal-vault-token` (`main.go:48-52`) |
| `xkmsctl` | CLI client | Global flags in `cmd/xkmsctl/root.go:116-166`: `--config`, `--backend` (default `software`), `--key-dir`, `-o/--output`, `-v/--verbose`, `--transport`, `-s/--server`, `--tls-cert`, `--tls-key`, `--tls-ca`, `--token`, `--spki-pin`, `--so-pin`, `--pkcs11-module`, `--pkcs11-slot`, `--pkcs11-pin` |

### Ports

`xkmsd` has no port flags; it binds what the YAML names. The shipped column
is `configs/xkmsd.yaml`. The library fallback is what a package substitutes
when it is embedded with a zero port or no address.

| Protocol | Config key | Shipped | Library fallback |
|---|---|---|---|
| REST | `server.rest_port` | 8443 | 8443 (`pkg/api/rest/server.go:299`) |
| HTTP/3 (QUIC) | `rest.http3` (on or off) | on `rest_port` | — |
| gRPC | `server.grpc_port` | 9443 | none |
| MCP | `server.mcp_port` | 9444 | 9444 (`DefaultMCPPort`, `pkg/config/config.go:316`); SDK dials `localhost:9444` (`sdk/go/options.go:33`) |
| Noise | `server.noise_port` (`pkg/config/config.go:330`) | 8447 in `configs/xkmsd-local.yaml:10` | 8445 (`DefaultNoisePort`, `pkg/trust/bootstrap/bootstrap.go:103`) |
| Metrics | `metrics.port` | 9090 | none |

MCP uses one port, 9444, in the shipped configs, the config default and the
SDK; it does not collide with the Noise default (8445).

### API surfaces

- **REST** — the route table is `pkg/api/rest/routes.go`. Most routes live
  under `/api/v1`; WebAuthn, invites, users and SSH have their own prefixes.
  See [api.md](./api.md#rest-api).
- **gRPC** — `xkms.v1.KeystoreService`
  (`pkg/api/grpc/proto/xkmsv1/xkms.proto:15`).
- **MCP** — each xkms method is an MCP tool named `xkms_<method>`, with dots
  turned into underscores. It takes one optional `params_json` string
  argument (`pkg/mcptool/client.go:84-90`, `:406-420`). The embedded node also
  derives one tool per gRPC method; see [api.md](./api.md#mcp).

### Common CLI verbs

```bash
xkmsctl version
xkmsctl backends list
xkmsctl backends info <backend>
xkmsctl key generate <key-id> --key-type signing
xkmsctl key list
xkmsctl key get <key-id>
xkmsctl key sign <key-id> <data> --hash sha256
xkmsctl key verify <key-id> <data> <signature>
xkmsctl key delete <key-id>
```

`--key-type` takes `tls` (the default), `signing`, `encryption` or
`symmetric` (`cmd/xkmsctl/key.go:2014`). `--hash` defaults to `sha256`
(`key.go:2037`). The key verbs are documented in [key-management → CLI](../key-management/cli.md).

### Configuration skeleton

Ports live under `server:` as `*_port` integers, and protocols are switched
on under `protocols:` (`ServerConfig`, `pkg/config/config.go:319`;
`ProtocolsConfig`, `config.go:361`).

```yaml
server:
  host: "127.0.0.1"
  rest_port: 8443
  grpc_port: 9443
  mcp_port: 9444

protocols:
  unix: true
  rest: true
  grpc: true
  mcp: true

auth:
  enabled: true
  type: composite  # mtls, jwt, composite; "adaptive" was removed (pkg/server/server.go:1772)
  jwt:
    public_key_file: /etc/xkms/jwt-public.pem   # config.go:633

metrics:
  enabled: true
  path: /metrics
  port: 9090

backends:          # a struct keyed by backend name (BackendsConfig, config.go:1167)
  software:
    enabled: true
    path: "xkms-data/keys/software"
```

Every key can also be set from the environment as `XKMS_<PATH>`, with nesting
joined by underscores. For example, `logging.level` becomes
`XKMS_LOGGING_LEVEL` (`pkg/config/load.go:40`, `:259-260`).

### Build and test

```bash
make build            # all binaries
make build-server     # xkmsd
make build-cli        # xkmsctl
make test             # unit tests; make test-<pkg> for one package
make integration-test # devcontainer; make integration-test-<area> per area
make coverage
make proto            # regenerate gRPC stubs
```

### Health

`GET /health`, `/health/live`, `/health/ready` and `/health/startup` are
public (`pkg/api/rest/routes.go:155-159`).

### Resources

- [Architecture index](./architecture.md)
- [Architecture overview](./architecture.md#architecture-overview)
- [api.md](./api.md)
- [host-embedding](../host-embedding/engineering.md)
- [Build toggles](../crypto-backends/engineering.md#build-toggles)
- [Getting started](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md)

## Authentication adapter framework

> The `pkg/auth` authenticator seam and how `xkmsd` builds it from `auth:`; [rbac](../rbac/engineering.md) is normative for authorization.

### Interface

Every transport authenticates through one interface,
`auth.Authenticator` (`pkg/auth/auth.go:48`):

```go
type Authenticator interface {
    AuthenticateHTTP(r *http.Request) (*Identity, error)
    AuthenticateGRPC(ctx context.Context, md metadata.MD) (*Identity, error)
    Name() string
}
```

`auth.Identity` is an alias for go-qrdb's `qrdbsdk.Identity`
(`auth.go:42`). The authenticators fill `Subject`, `Roles` and `TenantID`
(for example `pkg/auth/jwt.go:232-260`).
A handler reads it back with `auth.GetIdentity(ctx)` (`auth.go:98`).

Never decide authorization from the identity's role strings. `Roles` holds
qrdb role identifiers, so comparing it with a role name matches nothing real
(go-xkms#1074). Use `(*auth.Authorizer).Authorize(ctx, identity, resource,
action)` (`pkg/auth/authorize.go:65`) for a resource:action decision, or
go-qrdb's `qrdbsdk.HoldsSystemRole` over `auth.NewRoleNameResolver`
(`pkg/auth/rolemembership.go:62`) where the decision really is role
membership.

### Authenticators

| Type | Constructor | `Name()` | Purpose |
|---|---|---|---|
| `JWTAuthenticator` | `NewJWTAuthenticator(*JWTConfig)` (`jwt.go:64`) | `jwt` | Bearer token verified against `JWTConfig.PublicKey`, with optional `Issuer`, `Audience`, `HeaderName` and `ExternalIssuer` (`jwt.go:50`). Tokens of an external issuer grant no roles; their roles come from go-qrdb |
| `MTLSAuthenticator` | `NewMTLSAuthenticator(*MTLSConfig)` (`mtls.go:142`) | `qrdbsdk.MethodMTLS` | TLS client certificate; see below |
| `OIDCAuthenticator` | `NewOIDCAuthenticator(ctx, *OIDCConfig)` (`oidc.go:163`) | `oidc` | OIDC ID and access tokens; `OIDCConfig` (`oidc.go:98`) takes `Issuer`, `ClientID`, `Audience`, `JWKSCacheTTL` (default one hour) and `HTTPClient` |
| `CompositeAuthenticator` | `NewCompositeAuthenticator(...Authenticator)` (`composite.go:35`) | `composite` | Tries each in order. The first success wins; if all fail, the last error is returned (`composite.go:29`) |
| `NoOpAuthenticator` | `NewNoOpAuthenticator()` (`noop.go:28`) | `noop` | Admits every request anonymously. `xkmsd` never builds it, and the bearer bridge admits nothing through it |
| `QRDBBearerAuthenticator` | `NewQRDBBearerAuthenticator(source)` (`qrdb_bearer.go:62`) | `jwt` | Carries a host's session tokens into an embedded go-qrdb node's authenticator chain (`qrdb_bearer.go:50`) |
| `StaticTokenAuthenticator` | `NewStaticTokenAuthenticator(token, binding, users)` (`statictoken.go:54`) | `statictoken` | One per-launch bearer token, accepted over loopback HTTP only, for the desktop standalone mode (`statictoken.go:37`) |
| `LiveAuthenticator` | `NewLiveAuthenticator(a)` (`live.go:68`) | the wrapped one | Wraps an authenticator so it can be replaced while requests are in flight (`live.go:56`) |

`OIDCAuthenticator` is a library type only: `xkmsd` never builds it from
configuration.

#### mTLS

`MTLSConfig` (`pkg/auth/mtls.go:109`) has four optional fields:

- `ExtractMetadata`: derives certificate metadata.
- `ExtractSubject`: defaults to the certificate's Common Name.
- `UserStore`: maps a certificate to a user.
- `TrustDomain`: the cluster SPIFFE trust domain. A certificate that names a
  tenant names it only when its first OU and its SPIFFE SAN trust domain agree.

With a `UserStore` set, the user is found by the certificate's SPKI
thumbprint (`qrdbsdk.ComputeSPKIThumbprint`), and the identity is never
derived from certificate fields (`mtls.go:109`). The lookup fails closed:

| Outcome | Error |
|---|---|
| Account is disabled | `ErrUserDisabled` |
| Account's method policy excludes mTLS | `*qrdbsdk.AuthMethodNotPermittedError` |
| Certificate is bound to no user | `ErrCertNotBound` |
| Any other store failure | `*UserLookupError` |

#### PKCS#11-backed client TLS

`auth.NewPKCS11TLSConfig(*PKCS11TLSConfig)` (`pkg/auth/pkcs11_tls.go:324`)
returns a `*tls.Config`, a cleanup function and an error. The private key
never leaves the token. `PKCS11TLSConfig` (`pkcs11_tls.go:57`) has these
fields:

| Field | Meaning |
|---|---|
| `ModulePath` | Path to a PKCS#11 shared object. Loading one is not supported yet: without `Module`, the call is refused with a `PKCS11TLSError` |
| `SlotID` | Slot to use |
| `PIN` | A `*secure.Secret`; nil is rejected |
| `CertLabel` | Optional; when empty, the first certificate is used |
| `CACerts` | Optional; when nil, the system roots are used |
| `Module` | A pre-initialised module; today the only source of a token |

### How xkmsd builds the authenticator

`(*Server).buildAuthenticator` (`pkg/server/server.go:1703`) reads `auth:`
(`AuthConfig`, `pkg/config/config.go:442`). The result verifies xkms's REST
routes and, registered on the embedded node with `node.WithAuthenticators`
after mTLS (`pkg/server/qrdb_node.go:176`), the node's gRPC, MCP and HTTP/3
surfaces too:

| `auth.type` | Result |
|---|---|
| `enabled: false`, or `none`/`noop`/`""` | Refused with `ErrAuthenticationDisabled` (`server.go:1723-1731`): there is no unauthenticated mode |
| `jwt` | `JWTAuthenticator`. Requires `auth.jwt.public_key_file`, else `ErrJWTPublicKeyRequired` |
| `mtls` | `MTLSAuthenticator` with the qrdb user store. Requires `tls.enabled`, else `ErrMTLSRequiresTLS` |
| `composite` | `auth.composite.methods` (`jwt`, `mtls`) chained in order (`server.go:1808`) |
| `adaptive` | Removed. Fails with `ErrAdaptiveRemoved` and names `composite` as the replacement (`server.go:1766-1772`, `pkg/config/auth.go:47-49`) |
| anything else | `ErrUnknownAuthType`: fails closed |

When `composite.methods` is empty, the chain is derived
(`server.go:1860`):

- JWT is added when `public_key_file` is set or a token issuer exists.
- mTLS is added when TLS is enabled.
- A single result is used bare, without a composite wrapper.
- An empty result is `ErrCompositeMethodsRequired`.

```yaml
auth:
  enabled: true
  type: composite
  jwt:
    public_key_file: /etc/xkms/jwt-public.pem
  composite:
    methods: ["jwt", "mtls"]
  enable_rbac: true
```

`auth.enable_rbac` builds an `auth.Authorizer` over the qrdb RBAC client. If
there is no qrdb identity plane, the server logs a warning and authorisation
is permissive (`server.go:2042`). See
[RBAC configuration](../rbac/engineering.md#configuration).

### TLS

`tls:` (`TLSConfig`, `pkg/config/config.go:404`) is turned into a
`*tls.Config` by `(*TLSConfig).LoadTLSConfig` (`pkg/config/tls.go:26`). It
has these keys:

- `cert_file`, `key_file` and `ca_file`
- `client_auth` and `client_cas`
- `min_version` and `max_version`
- `cipher_suites` and `prefer_server_ciphers`
- `watch_cert_files`
- `server_cn`, `extra_sans` and `include_localhost_sans`

`client_auth` maps onto Go's `tls.ClientAuthType` (`tls.go:101-113`):

| `client_auth` | `tls.ClientAuthType` |
|---|---|
| `none` or `""` | `NoClientCert` |
| `request` | `RequestClientCert` |
| `require` | `RequireAnyClientCert` |
| `verify` | `VerifyClientCertIfGiven` |
| `require_and_verify` | `RequireAndVerifyClientCert` |

### Embedding example

```go
tlsConfig, err := (&config.TLSConfig{
    Enabled:    true,
    CertFile:   "server.pem",
    KeyFile:    "server-key.pem",
    CAFile:     "ca.pem",
    ClientAuth: "require_and_verify",
}).LoadTLSConfig()

jwtAuth, err := auth.NewJWTAuthenticator(&auth.JWTConfig{PublicKey: pub})
chain, err := auth.NewCompositeAuthenticator(
    auth.NewMTLSAuthenticator(&auth.MTLSConfig{UserStore: users}),
    jwtAuth,
)

srv, err := rest.NewServer(&rest.Config{ // pkg/api/rest/server.go:119, :288
    Port:          8443,
    Backends:      backends,
    TLSConfig:     tlsConfig,
    Authenticator: chain,
})
```

In a handler:

```go
identity := auth.GetIdentity(r.Context())
if err := authorizer.Authorize(r.Context(), identity, auth.ResourceBackends, auth.ActionList); err != nil {
    // 403
}
```

`auth.ResourceBackends` is defined at `pkg/auth/permissions.go:66` and
`auth.ActionList` at `:231`. Families go-qrdb's SDK re-exports (keys,
certs, users, ...) have no `auth.Resource*` constant: their gates name the
SDK's `qrdbsdk.Permission*` constant.
