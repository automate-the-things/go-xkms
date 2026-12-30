# Trust Bootstrap — Engineering Contract

> **Status: NORMATIVE** · Feature: `trust-bootstrap` · Repo: `go-xkms` · Last verified: 2026-10-12

## Exported surface — `pkg/trust/bootstrap`

```go
type Mode string

const (
	ModeAuto   Mode = "auto"
	ModeDANE   Mode = "dane"
	ModeNoise  Mode = "noise"
	ModeSPKI   Mode = "spki"
	ModeDirect Mode = "direct"
	ModeTOFU   Mode = "tofu"
)

const DefaultNoisePort = "8445"

func Fetch(ctx context.Context, cfg Config) (*CABundle, error)

// Trust-verified client *tls.Config constructors (custom-verifier pattern).
func NewDANETLSConfig(ctx context.Context, cfg *DANEConfig, hostname string, port uint16) (*tls.Config, error)
func NewSPKIPinTLSConfig(pin string) (*tls.Config, error)
func NewTOFUTLSConfig(ctx context.Context, pinStore truststrap.PinStore, endpoint string,
	confirm func(ctx context.Context, pin *truststrap.Pin) error) (*tls.Config, error)
```

`NewTOFUTLSConfig` (#139) is the endpoint-level TOFU verifier, keyed by
`"host:port"`: the first connection captures the leaf's SHA-256 SPKI pin,
offers it to `confirm` (an error refuses the connection and persists
nothing), and persists it through `pinStore`; every later connection must
present that pin. The verifier runs in `VerifyConnection` with session
tickets disabled, so a resumed session cannot bypass it, and a pin store
that fails for any reason other than "no pin recorded" is an error, never a
fresh capture. The `Pin` record it writes is the one truststrap's
bundle-fetching TOFU bootstrapper writes (`Source: "tofu"`), so the TLS
path and the bundle path share one store.

`Mode` values **match the canonical CLI verb and the SDK accessor name** by
design (`bootstrap.go:57-59`). Renaming one without the others is a defect.

### `Config`

| Field | Type | Meaning |
|---|---|---|
| `Mode` | `Mode` | **Required.** Dispatch strategy. |
| `ServerURL` | `string` | Canonical xkms server URL, e.g. `https://kms.example.com:8443`. Needed by every mode except pure Noise — and Noise reads it to derive an address when `NoiseConfig.ServerAddr` is empty. |
| `BundlePath` | `string` | Overrides the CA-bundle path. Empty = the canonical unauthenticated route `/v1/ca/bootstrap`. |
| `PerMethodTimeout` | `time.Duration` | Caps each mode attempt, and each `ModeAuto` fallback. Zero = go-truststrap's default. |
| `Logger` | `*slog.Logger` | Nil disables per-call logging. Set it — bootstrap audit trails are otherwise incomplete. |
| `DANE` | `*DANEConfig` | Required for `ModeDANE`; optional knob under `ModeAuto`. |
| `Noise` | `*NoiseConfig` | Required for `ModeNoise`; optional under `ModeAuto`. |
| `SPKI` | `*SPKIConfig` | Required for `ModeSPKI`; optional under `ModeAuto`. |
| `Direct` | `*DirectConfig` | Required for `ModeDirect`; optional under `ModeAuto`. |
| `TOFU` | `*TOFUConfig` | Required for `ModeTOFU`. Under `ModeAuto`, used only when non-nil **and** `TOFUMethodOrder` contains `ModeTOFU`. |
| `TOFUMethodOrder` | `[]truststrap.Method` | Overrides the auto order to include TOFU. Nil = truststrap's `DefaultMethodOrder`, which does not include TOFU. Consulted only when `Mode == ModeAuto && TOFU != nil`. |

### `NoiseConfig`

```go
type NoiseConfig struct {
	ServerAddr          string // "host:port"; derived from ServerURL via DeriveNoiseAddr when empty
	ServerStaticKey     string // hex 32-byte Curve25519 point: offers Noise_NK (SuiteNoiseNK)
	ServerP256StaticKey string // hex uncompressed P-256 point (130 chars): offers TSBOOT1_P256_AESGCM_SHA256
	Suite               byte   // 0 = by policy; SuiteNoiseNK or SuiteP256AESGCM pins one
}
```

At least one key is required. The client offers every suite it holds a key for
**and** this build can run; `Suite` pins one. The zero value selects by policy:
the approved suite whenever FIPS is enforced, otherwise Noise_NK when its key
is configured, else P-256. A FIPS client needs `ServerP256StaticKey` to use
this transport at all — the value `xkmsctl bootstrap noise show-p256-key`
prints for the server's key.

### The other sub-configs

| Type | Fields | Source |
|---|---|---|
| `DANEConfig` | `Hostname`, `DNSServer`, `DNSOverTLS`, `DNSTLSServerName` | `bootstrap.go:176-191` |
| `SPKIConfig` | `Pin`: hex SHA-256 SPKI pin, 64 characters | `bootstrap.go:229-233` |
| `DirectConfig` | none; a non-nil value enables direct mode | `bootstrap.go:239` |
| `TOFUConfig` | `PinStore truststrap.PinStore` (required), `ConfirmFunc` | `bootstrap.go:251-264` |

`TOFUConfig.ConfirmFunc` runs before a newly captured pin is persisted. If it
returns an error, the fetch fails with `truststrap.ErrTOFURejected` and nothing
is stored. If it is nil, new pins are accepted and a WARNING line is logged.

`NewDANETLSConfig` takes its hostname from `DANEConfig.Hostname` when set,
otherwise from the `hostname` argument. With neither, it returns
`ErrHostnameRequired`. The TLSA lookup requires DNSSEC-authenticated answers
(`RequireAD`) (`tlsconfig.go:27`, `:45-64`).

`NewStoragePinStore(storage.Backend)` is the `truststrap.PinStore` used for
TOFU (`pinstore_qrdb.go:108-113`). A nil backend gives `NilBackendError{}`.
Each pin is stored as JSON under `trust/tofu/pins/<host:port>`, built with
`net.JoinHostPort`, so IPv6 hosts are bracketed (`pinstore_qrdb.go:29`, `:116`).
The SDK aliases are in `sdk/go/bootstrap/bootstrap.go`: `NewDANETLSConfig`
(`:98`), `NewSPKIPinTLSConfig` (`:102`) and `NewStoragePinStore` (`:128`).

### `CABundle`

```go
type CABundle struct {
	PEM          []byte     // PEM-encoded chain
	Certificates [][]byte   // individual DER certificates
	ContentType  string     // what truststrap reported, e.g. "application/pem-certificate-chain"
}
```

### Errors

```go
var ErrInvalidMode       = errors.New("trust bootstrap: invalid mode")
var ErrModeNotConfigured = errors.New("trust bootstrap: mode not configured")
var ErrServerURLRequired = errors.New("trust bootstrap: server URL required")
var ErrFetch             = errors.New("trust bootstrap: fetch failed")

type FetchError struct {
	Mode  Mode
	Cause error
}
func (e *FetchError) Error() string
func (e *FetchError) Is(target error) bool   // matches ErrFetch
func (e *FetchError) Unwrap() error          // the truststrap-typed cause
```

Client-side suite resolution for `ModeNoise` has its own, all reached through
`errors.Is` on the `FetchError`:

```go
var ErrSuiteKeyMissing = errors.New("trust bootstrap: no server static key configured for suite")
var ErrSuiteKeyInvalid = errors.New("trust bootstrap: server static key invalid for suite")
var ErrNoSuite         = errors.New("trust bootstrap: no bootstrap suite can be offered")
var ErrBundleMalformed = errors.New("trust bootstrap: malformed certificate in CA bundle response")

type SuiteError struct{ Suite byte; Cause error }   // Cause: ErrSuiteKeyMissing | ErrSuiteKeyInvalid | ErrSuiteUnavailable
type NoSuiteError struct{ Noise, P256 error }       // Is(ErrNoSuite); Unwrap() []error exposes both reasons
type BundleCertificateError struct{ Index int; Cause error }
```

`ErrSuiteUnavailable` (from `suite.go`) is the reason a `NoSuiteError` carries
when the build cannot run the only configured suite — a FIPS client holding a
Curve25519 key and nothing else. Handshake and transport failures keep wrapping
go-truststrap's `ErrFetchFailed`, exactly as the facade this composition
replaced did.

The TOFU TLS verifier has its own typed errors:

```go
var ErrTOFUPinStoreRequired = errors.New("trust bootstrap: tofu requires a pin store")

type TOFUEndpointError struct{ Endpoint, Reason string }              // not a "host:port"
type TOFUPinStoreError struct{ Op, Host string; Port int; Err error }  // Get/Put failed, NOT first use
type TOFUPinMismatchError struct{ Host string; Port int; Stored, Presented string; Err error }
```

`TOFUPinMismatchError` unwraps to `spkipin.ErrSPKIPinMismatch`; a refused
confirmation surfaces as truststrap's `TOFURejectedError` carrying the pin
that was offered; no certificates presented is `spkipin.ErrNoCertificates`.

Use `errors.Is(err, ErrFetch)` for "any fetch-level failure" and
`errors.As`/`errors.Unwrap` to recover the truststrap cause for finer dispatch.
`FetchError.Mode` tells you which anchor was being attempted, which is the field
that makes an `ModeAuto` failure diagnosable.

## Exported surface — `pkg/trust/resolver`

The resolver is scope-keyed. For a `(scope, endpoint)` pair it runs the scope's
strategies in order and returns the first success. It runs the network
strategies through `bootstrap.Fetch` (`resolver.go:506`). The local ones,
`embedded`, `ca-file` and `provider-ca`, it handles itself.

| Strategy | Anchor | Source |
|---|---|---|
| `dane` | DNSSEC-validated TLSA | `config.go:40` |
| `noise` | the server's static bootstrap key | `config.go:44` |
| `spki` | SHA-256 SPKI pin of the leaf | `config.go:48` |
| `embedded` | `x509.SystemCertPool`; no fetch, and `CABundlePEM` returns `nil, nil` | `config.go:52`, `resolver.go:443` |
| `ca-file` | a PEM file on local disk | `config.go:55` |
| `provider-ca` | an injected `CABundleProvider` | `config.go:59` |
| `tofu` | first-use pin, via `WithTOFUPinStore` | `config.go:66` |

Scopes are free-form keys under `trust.scopes` in the xkmsd config
(`pkg/config/config.go:70`, `resolver/config.go:72-125`):

```yaml
trust:
  scopes:
    default:
      strategies: [dane, noise, spki, embedded]
      server-url: "https://kms.example.com:8443"
      hostname: "kms.example.com"
      per-method-timeout: 10s
      dane:
        dns-server: "198.51.100.53:53"
        dns-over-tls: false
      spki:
        pin: "<64-hex-chars>"      # or pin-file: <path>
    internal:
      strategies: [provider-ca]
```

The other scope keys are `bundle-path`, `install-to-system-trust`, `noise`
(see Configuration below), `tofu`, `ca-file` and
`dane.dns-tls-server-name`. `tofu:` takes no fields
(`TOFUScopeConfig struct{}`, `config.go:167`); its store is runtime state.

**Validation** (`ScopeConfig.validate`, `config.go:217-289`) returns
`*ErrInvalidConfig` when:

- `strategies` is empty, or names an unknown strategy;
- a `noise:` block has neither key, or has no `server-addr`;
- `per-method-timeout` is negative.

When `spki.pin` is empty and `spki.pin-file` is set, validation reads the file,
trims whitespace, and uses the result as the pin. A `tofu` strategy with no
store fails with `ErrTOFUPinStoreRequired{}`.

```go
func New(cfg *Config, opts ...Option) (Resolver, error)   // resolver.go:153
// Options: WithLogger, WithPinStore, WithCABundleProvider,
//          WithTOFUPinStore(truststrap.PinStore), WithTOFUConfirmFunc

type Resolver interface {
	TLSConfig(ctx context.Context, scope, endpoint string) (*tls.Config, error)
	CAPool(ctx context.Context, scope, endpoint string) (*x509.CertPool, error)
	CABundlePEM(ctx context.Context, scope string) ([]byte, error)
}
type PinStore interface         { SPKIPin(ctx context.Context, endpoint string) (string, error) }
type CABundleProvider interface { CABundle(ctx context.Context) ([]byte, error) }

func InstallToSystemTrust(bundlePEM []byte, certPath string) error // install.go:27
```

How the resolver behaves:

- `New` returns `ErrNilConfig{}` for a nil config. It then validates the config,
  treating TOFU as allowed only when a TOFU store was supplied.
- An unknown scope is `*ErrScopeNotConfigured` (`resolver.go:296`).
- An endpoint without a port is assumed to use 443 (`resolver.go:33`).
- Only `CAPool` caches. It keeps successful pools in a `sync.Map` keyed by
  `(scope, endpoint)` (`resolver.go:142`, `:229-258`). `TLSConfig` and
  `CABundlePEM` resolve again on every call.
- When every strategy fails, the error is `*ErrNoStrategySucceeded`. Its
  `Attempts` list holds one `Attempt{Strategy, Err}` per strategy, in chain
  order, and `Unwrap() []error` exposes each cause (`errors.go:156-183`).
- `InstallToSystemTrust` refuses an empty bundle with `ErrCABundleEmpty`. It
  creates parent directories at 0755 and writes the file at 0644. A failure is
  `*ErrWriteFailed`.

**Parsed but unread, as shipped:** nothing in go-xkms calls
`InstallToSystemTrust` except the SDK aliases. The `install-to-system-trust`
scope key decodes but has no effect.

Typed errors (`pkg/trust/resolver/errors.go`):

| Error | Meaning |
|---|---|
| `ErrNilConfig{}` | nil `*Config` passed to `New` |
| `*ErrScopeNotConfigured` | scope absent from `Config.Scopes` |
| `*ErrInvalidConfig` | a scope field is missing or malformed |
| `*ErrFetchFailed` | one strategy's fetch failed |
| `ErrCABundleEmpty{}` | the bundle had zero bytes |
| `ErrCABundleParse{}` | the bundle had bytes but no parseable PEM |
| `*ErrWriteFailed` | `InstallToSystemTrust` could not write |
| `ErrProviderCAUnavailable{}` | `provider-ca` with no injected provider |
| `*ErrPinNotFound` | no SPKI pin in the `PinStore` or the scope |
| `*ErrCAFileRead` | `ca-file` could not be read |
| `*ErrEndpointInvalid` | the endpoint or `server-url` does not parse |
| `ErrTOFUPinStoreRequired{}` | `tofu` with no `WithTOFUPinStore` |
| `*ErrNoStrategySucceeded` | every strategy in the chain failed |

The SDK exposes the resolver in two places:

- `sdk/go/trust/resolver` re-exports it under the same names. It adds
  `LoadTrustConfig(path)` (`resolver.go:136`) to read the `trust:` section of
  a config file.
- The flat `sdk/go` package uses a `TrustResolver` prefix, for example
  `TrustResolverNew`, `TrustResolverWithLogger` and
  `TrustResolverInstallToSystemTrust` (`sdk/go/trust.go:157`, `:165`, `:184`).
  This avoids clashing with the `TrustBootstrap*` names in the same package.

## Exported surface — `pkg/trust/dane` (re-exported by `sdk/go/dane`)

The publishing half of DANE. go-xkms derives TLSA records but ships no DNS
code: the application that owns the zone supplies the publisher
(`pkg/trust/dane/publisher.go:14-20`). Nothing inside go-xkms registers one.

| Name | Contract |
|---|---|
| `Record{Name, Usage, Selector, MatchingType, Data, TTL}` | one TLSA record; `Data` is hex (`publisher.go:43`) |
| `DANEPublisher` | `PublishDANE(ctx, records []Record) error`; implementations must be safe for concurrent use (`publisher.go:70`) |
| `ErrNoDANEPublisher` | `dane: no publisher configured` (`publisher.go:78`) |
| `BuildRecords(cert, hostname, port)` | DANE-TA records over both selectors and both SHA variants, via go-truststrap's `GenerateCommonTLSARecords`, each with `DefaultTTL` (`publisher.go:86`) |
| `DefaultTTL` | `3600` seconds (`publisher.go:36`) |
| `UsageDANETA`, `UsageDANEEE`, `SelectorFullCert`, `SelectorSPKI`, `MatchingSHA256`, `MatchingSHA512`, `ComputeTLSAData`, `ErrInvalidCertificate` | the TLSA field values and digest helper (`pkg/trust/dane/truststrap.go`) |

The SDK aliases are `sdk/go/dane/dane.go:27` (`Record`), `:30`
(`DANEPublisher`), `:39` (`ErrNoDANEPublisher`) and `:43` (`BuildRecords`).
For hand-run record generation and checks, see `xkmsctl bootstrap dane` in
[`cli.md`](cli.md).

## Admin read of the listener's own public keys — `pkg/xkms` (go-xkms#632)

```go
// pkg/api/transport
type BootstrapListenerKeysResponse struct {
	NoisePublicKey string `json:"noise_public_key,omitempty"`
	P256PublicKey  string `json:"p256_public_key,omitempty"`
}

type BootstrapServicer interface {
	BootstrapListenerKeys(ctx context.Context) (*BootstrapListenerKeysResponse, error)
}
```

Both fields are hex-encoded in exactly the form `NoiseConfig` above accepts:
`NoisePublicKey` is `NoiseConfig.ServerStaticKey` / `--noise-key`, and
`P256PublicKey` is `NoiseConfig.ServerP256StaticKey` / `--p256-key` —
`decodeSuiteKey` (hex-decode, then a suite-specific length check) is the
only validation either one ever needs. There is no SPKI pin field: the raw
public key already IS what pins the listener for this transport, exactly as
it does for a manually-distributed key from `xkmsctl bootstrap noise
show-key`/`show-p256-key`. An earlier revision additionally reported a
SHA-256 hash of each key; it was removed before release as invented
surface — see [`architecture.md`](architecture.md) §Reporting the listener's
own identity.

```go
// pkg/xkms
func (s *XKMSService) SetBootstrapListenerKeys(keys *transport.BootstrapListenerKeysResponse)
func (s *XKMSService) ClearBootstrapListenerKeys()
func (s *XKMSService) BootstrapListenerKeys(ctx context.Context) (*transport.BootstrapListenerKeysResponse, error)

var ErrBootstrapListenerNotEnabled = errors.New("keystore: bootstrap listener not enabled")
```

`SetBootstrapListenerKeys`/`ClearBootstrapListenerKeys` are called only from
`pkg/server` (`startNoiseBootstrap`'s publish step, and `Server.shutdown`'s
claim step) — never from a transport handler, which only ever calls the
read method. `BootstrapListenerKeys` returns a defensive copy; mutating the
returned pointer cannot reach the servicer's stored state. Every transport
exposes it as `BootstrapListenerKeys(ctx)` (REST `GET /api/v1/bootstrap/keys`,
gRPC/Unix `BootstrapListenerKeys`, QUIC the same JSON route, MCP
`bootstrap.showKeys`, embedded a direct call). The permission is
`bootstrap:read`, declared `ScopeSelf` in `pkg/apimodule/module_scopes.go`
and granted only to Admin/Owner — see
[`architecture.md`](architecture.md) §Reporting the listener's own identity.

## Invariants

- **`Fetch` is stateless.** Each call constructs a fresh bootstrapper, runs,
  closes, returns. **There is no caching between calls.** A caller wanting a
  cached bundle owns the cache and its invalidation.
- **A nil sub-config means "not configured".** `ModeAuto` skips it silently; a
  single-mode `Fetch` returns `ErrModeNotConfigured`. Do not "helpfully" make
  single-mode fall back.
- **TOFU is never in the auto chain by accident.** Two explicit acts are needed
  — set `Config.TOFU` and list `ModeTOFU` in `TOFUMethodOrder`. The code comment
  states the reason: a TOFU fallback in a pinned environment is a security
  hazard. Do not add it to the default order.
- **The bundle is returned, never installed.** This package does not write to a
  trust store.
- **`DeriveNoiseAddr` joins the server URL's host with `DefaultNoisePort`
  ("8445") when no explicit address is given.** It parses the URL, so the
  URL's own port, path and userinfo are dropped and an IPv6 literal stays
  bracketed (`https://[fd00::1]` and the bare `fd00::1` both derive
  `[fd00::1]:8445`); a URL with no
  host derives nothing, which `fetchNoise` reports as `ErrServerURLRequired`.
  See the port conflict below.
- **Client suite resolution fails closed.** An unavailable suite is skipped; a
  configured key that will not decode is a `SuiteError`, never a fall-through
  to the other suite; a pinned suite reads only its own key, so the other
  suite's key, stale or malformed, is never consulted; a pinned suite the
  build cannot run is a `SuiteError`
  checked before any key is read; nothing left is a `NoSuiteError`.
  Availability comes from `EnsureSuiteAvailable`, the same probe the listener
  uses — never from a build tag, because the released FIPS artifact is built
  with `GOFIPS140` and no tag.
- **`ModeAuto` runs the same arms the single modes run.** The Auto walk is
  this package's: it steps through go-truststrap's `DefaultMethodOrder` (or
  `TOFUMethodOrder` when TOFU is armed), runs each armed method's own
  single-mode fetcher under `PerMethodTimeout`, and reports failure as
  `FetchError{Mode: auto}` wrapping go-truststrap's `AggregateError`, one
  `AttemptError` per method tried. The Noise arm is therefore the
  suite-negotiating client above, so a P-256-only configuration bootstraps
  under `ModeAuto` exactly as under `ModeNoise`. It moved here because
  go-truststrap's own dispatcher builds its Noise arm from its facade config,
  which cannot carry the P-256 key (go-truststrap#51); under it a P-256-only
  client had no Noise arm and died with a misleading `ErrModeNotConfigured`.
  An arm is skipped, not failed, when its sub-config is present but empty
  (`Noise` with neither key, `SPKI` with no pin); nothing armed at all is
  `ErrModeNotConfigured`.
- **Concurrency.** `Fetch` is safe to call concurrently; it shares no state.
- **`NoiseServer.Stop`'s nil is authoritative.** The re-exported server
  (go-truststrap v0.4.0-alpha) returns nil from `Stop` only after every
  handshake worker has exited, `ErrShutdownIncomplete` when the *caller's*
  context expires first, and `ErrServerNotStarted` before `Start`. Concurrent
  callers each wait under their own deadline and may see different outcomes,
  but none receives a nil unbacked by a real drain, and once drained every
  later `Stop` returns nil stably. A `NoiseServer` is single-use: `Start`
  succeeds once and every later call returns `ErrServerAlreadyStarted`. The
  only condition under which material the workers read — the static keys'
  protected pages — may be destroyed is that nil; xkmsd's `noiseStopDrained`
  reads nothing else. It used to also require the caller's deadline to be
  unexpired, which was the only signal under the previous pin (`Stop` then
  returned nil on its own timeout path); against the current contract that
  conjunct retained a key that was safe to wipe whenever the drain completed
  as the deadline expired, and reported a shutdown incomplete that was not
  (go-xkms#83). `TestNoiseStop_NilIsAuthoritative` holds the contract against
  the pinned server, with a live worker and concurrent callers, under
  `-race -count=200`.
- **The lifecycle sentinels are re-exported.** `ErrNoiseShutdownIncomplete`,
  `ErrNoiseServerNotStarted` and `ErrNoiseServerAlreadyStarted` are the
  upstream values (`TestNoiseServerSentinels_AreTheUpstreamValues`), and
  `sdk/go/bootstrap` aliases them, so a consumer orchestrating `Stop` matches
  them with `errors.Is` without importing go-truststrap, which only this
  package composes. `TestSDKNoiseServerLifecycleSentinels` reaches all three
  through the SDK surface alone (go-xkms#498).

**Fail closed:** an unverifiable anchor, an unresolvable TLSA, a Noise key
mismatch, an SPKI pin mismatch, or a changed TOFU pin all return an error. None
of them degrade to an unverified fetch.

- **`BootstrapListenerKeys` never returns a response with every field empty.**
  Not-yet-published is `ErrBootstrapListenerNotEnabled`, distinct from "no
  suite offered" (which is a per-suite empty pair inside an otherwise
  populated response). A caller must be able to tell "ask again later" from
  "this build only serves the other suite."
- **Only public bytes ever cross the `SetBootstrapListenerKeys` boundary.**
  The publish step in `pkg/server` builds the response from
  `NoiseStaticKey.Public` / `P256StaticKey.PublicBytes()` only; it never holds
  a reference to the private scalar past that call.

## Configuration

Server side — the ports the bootstrap channel uses:

```yaml
server:
  noise_port: 8447        # configs/xkmsd-local.yaml
protocols:
  noise: true             # the only switch that starts the listener
```

`server.noise_port` is `ServerConfig.NoisePort` (`pkg/config/config.go:320`).
When `protocols.noise` is set, validation rejects a port outside 1–65535
(`config.go:1572-1574`). Nothing checks that the port differs from the other
listeners' ports.

Only `protocols.noise` starts the listener (`pkg/server/server.go:2464-2467`).
**Parsed but unread, as shipped:** `bootstrap.noise.enabled`.

Every key can be overridden from the environment. The variable name is `XKMS_`
followed by the key path, with `.` and `-` turned into `_`. For example,
`XKMS_SERVER_NOISE_PORT` overrides `server.noise_port`
(`pkg/config/load.go:38`, `:163-198`).

Server side — custody of the static keys the listener serves each suite with
(`config.NoiseBootstrapConfig`, YAML key `bootstrap.noise`; go-xkms#35,
go-xkms#436) is now the barrier, not config:

```yaml
bootstrap:
  noise:
    enabled: true
```

`pkg/server/bootstrap_key_custody.go` resolves each suite's key on every boot,
in this order:

1. **Barrier configured** (`s.barrier != nil`, the embedded qrdb node's own
   system barrier, a `*seal.Barrier`):
   load the hex-encoded key already sealed under `bootstrap-noise/x25519-static-key`
   / `bootstrap-noise/p256-static-key` in the barrier's own key-value store
   (`seal.Barrier.Get`/`Put`, the same mechanism `pkg/server/credentials`
   uses for operator-owned credentials). If nothing is sealed yet
   (`isBarrierKeyNotFound`: `storage.ErrNotFound` from an xkms-backed barrier,
   `seal.ErrSecretNotFound` from a node-adopted one — the same `*seal.Barrier`
   type surfaces either sentinel depending on the storage backend underneath
   it), a fresh key is generated and sealed. Every path after the first
   leaves a sealed key in place, so the next boot always takes the first
   branch.
2. **No barrier** (`barrier.enabled: false`): a key persisted in plaintext hex
   at `<storage.path>/bootstrap-noise-x25519.key` (and
   `bootstrap-noise-p256.key`) is loaded, or generated and written there
   (0600, atomic temp-file-then-rename) with **one** warning that it is
   unprotected without a barrier. A missing `storage.path` (no data directory
   configured at all) has nowhere durable to persist to and falls back to an
   ephemeral-with-warning key rather than writing to an unpredictable
   location such as the process's working directory.

Either way, a key is never silently regenerated once one exists: an ephemeral
key that changes on every restart invalidates every client provisioned with
the old public key, which was the defect #35 closes.

There is no config-supplied key: `bootstrap.noise.static_key_hex` /
`static_key_file` / `p256_static_key_hex` / `p256_static_key_file` were
removed outright (go-xkms#35), not deprecated in place. Custody is exclusively
barrier-sealed or persisted-file, per the boot order above; a config file
still carrying one of those keys parses (config loaders ignore unknown keys)
but the value is never read.

The struct is still named `NoiseBootstrapConfig` and still lives under the
`bootstrap.noise` YAML key. That is historical — it predates the second suite.

The same block bounds the listener (`pkg/config/config.go:1316-1328`, applied
at `pkg/server/server.go:3147-3165`):

```yaml
bootstrap:
  noise:
    enabled: true
    max_connections: 100   # concurrent handshakes; <= 0 means 100
    read_timeout: 10s      # per read
    write_timeout: 10s     # per write
```

A timeout that does not parse as a Go duration is ignored and the 10-second
default stays, without an error or a warning.

**Parsed but unread, as shipped:** `bootstrap.spki` (`enabled`, `pin_sha256`)
and `bootstrap.dane` (`enabled`, `hostname`, `port`, `dns_server`) decode into
`SPKIBootstrapConfig` and `DANEBootstrapConfig`
(`pkg/config/config.go:1331-1353`), but no xkmsd code reads either. SPKI and
DANE are client-side anchors: the pin and the TLSA lookup are configured on the
client (`xkmsctl bootstrap` flags, or the resolver's scope), not on the server.

**Sequencing (Ruling 1, go-xkms#35):** the bootstrap listener is a network
service and so must not bind before the barrier is unsealed. This already
holds by construction and needs no extra gating here: `s.barrier` is set
inside `initEmbeddedQRDBNode` (`pkg/server/qrdb_node.go`), which blocks on
`serveSealedWindow` until the node reports unsealed before `New` can return
(`TestServeSealedWindow_SealedNodeProceedsAfterUnseal`,
`pkg/server/sealed_window_test.go`); `Start` — the only caller of
`startNoiseBootstrap`, which is what calls `loadNoiseStaticKey` — is never
reachable until `New` has returned. There is no path from a sealed barrier to
a bound Noise listener.

**Key-loading failures are not interchangeable.** A suite that is *unavailable
in this build* is skipped, which is the normal state of Noise_NK under FIPS. A
suite that is *configured but whose key will not load* fails the whole listener,
deliberately: falling through to the other suite would leave an operator looking
at a healthy port while every client provisioned for the broken suite failed to
connect. When no suite survives at all, construction fails with
`*server.ErrNoBootstrapSuite`, which carries the rejection reason for each suite
and unwraps to `bootstrap.ErrSuiteUnavailable`.

Client side — the resolver's `noise:` scope
(`resolver.NoiseConfig`, `trust.scopes.<name>.noise`):

```yaml
noise:
  server-addr: "kms.example.com:8447"
  server-static-key: "<64-hex-chars>"          # Noise_NK; skipped where the build cannot run it
  server-p256-static-key: "<130-hex-chars>"    # approved suite; required under FIPS
```

Validation requires at least one of the two keys. `xkmsctl bootstrap auto`
takes the same pair as `--noise-key` and `--p256-key`.

**Ports:** `DefaultNoisePort` is `"8445"`
(`pkg/trust/bootstrap/bootstrap.go:98`); MCP uses 9444 in the shipped configs,
the `pkg/config` default and the SDK, so the two do not collide.
`configs/xkmsd-local.yaml` sets `noise_port: 8447`; a client that derives the
Noise address from the server URL dials 8445, so pass `--noise-addr` when the
server sets another port. Full table:
[`../key-management/api.md`](../key-management/api.md) §Port conflicts.

**Second known disagreement:** `Config.BundlePath`'s doc comment says empty
means `/v1/ca/bootstrap` (the canonical unauthenticated route), while the CLI's
`--bundle-path` help text (`cmd/xkmsctl/bootstrap.go:243`) says the default is
`/api/v1/ca/bundle` — the *authenticated* route. Both routes exist and serve a
bundle, but only the first works before the client has credentials. Documented
as shipped; reconciling the two is an owner decision.

TOFU pin persistence is `pkg/trust/bootstrap/pinstore_qrdb.go`, backed by any
`pkg/storage` backend (`pinstore_qrdb.go:22`, `:108`). The pin store is a security boundary — treat write access to
it as equivalent to the ability to re-anchor trust.

## Persistence

Client side, only TOFU persists anything: the captured SPKI pin, through the
qrdb pin store. Every other mode is stateless. There is no bundle cache and no
pin cache for the non-TOFU modes.

Server side, the listener's own static keys persist (go-xkms#35): barrier-
sealed key-value storage when a barrier is configured, a fixed plaintext hex
file in the data directory otherwise. See Configuration above.

## Test strategy

- **Listener key custody (go-xkms#35)** — `pkg/server/bootstrap_key_custody_test.go`:
  sealed persist/load round trip across two `*Server`s sharing a barrier
  (`TestNoiseKeyCustody_SealedRoundTrip`, `TestP256KeyCustody_SealedRoundTrip`);
  legacy hex/file config migrates into the barrier with the deprecation
  warning logged exactly once, and a later boot with no legacy config finds
  the sealed key (`TestNoiseKeyCustody_MigratesLegacyHexAndDeprecates`,
  `TestP256KeyCustody_MigratesLegacyFileAndDeprecates`); a barrier failure
  that is not "nothing sealed yet" surfaces as `*server.ErrBarrierKeyLoad`
  rather than silently falling through
  (`TestNoiseKeyCustody_BarrierGetErrorWraps`,
  `TestP256KeyCustody_BarrierGetErrorWraps`); the no-barrier floor persists to
  a fixed 0600 file and does not re-warn on a later boot
  (`TestNoiseKeyCustody_NoBarrierPersistsToFileAndReloads`,
  `TestP256KeyCustody_NoBarrierPersistsToFileAndReloads`), and falls back to
  the pre-#35 ephemeral behavior only when there is no data directory either
  (`TestNoiseKeyCustody_NoBarrierNoDataDirStaysEphemeral`,
  `TestP256KeyCustody_NoBarrierNoDataDirStaysEphemeral`);
  `TestNoiseKeyCustody_ThroughNodeAdoptedBarrier` repeats the round trip
  through the SAME `*seal.Barrier` the embedded qrdb node hands back
  (`node.BarrierRegistry().SystemBarrier()`), which is where the two
  "not found" sentinels (`storage.ErrNotFound` vs `seal.ErrSecretNotFound`)
  this package's `isBarrierKeyNotFound` handles actually diverge. Sequencing
  (no listener before unseal) is proved separately by
  `TestServeSealedWindow_SealedNodeProceedsAfterUnseal` in
  `pkg/server/sealed_window_test.go`, cited rather than re-proved here.
- **Suite availability and the listener's keys** —
  `pkg/server/bootstrap_suite_test.go`, plus `pkg/trust/bootstrap/suite_test.go`
  and its `suite_fips_test.go` / `suite_nofips_test.go` pair. These run under
  **both** sets of build tags and assert the same invariants in each, because
  the property under test is "the listener offers whatever suite this binary can
  run" — a test that only held in one build could not distinguish that from
  "the listener offers Noise". `make test-server` and `make test-server-fips`
  are the two lanes; the FIPS one is the only target that compiles
  go-truststrap's X25519 refusal, and it runs a real P-256 handshake end to end
  rather than merely asserting the package builds.
- **Client suite resolution and real handshakes** —
  `pkg/trust/bootstrap/noise_client_test.go` runs in every build and keys its
  expectations on what the binary can run: a P-256-only bootstrap completes
  everywhere, both-keys completes everywhere, and the Curve25519-only
  configuration completes where Noise is runnable and is the typed `NoSuite`
  refusal where it is not. The fail-closed branches a fixed build cannot
  reach are driven by injecting the probe's answer. `noise_client_fips_test.go`
  (`//go:build fips`) asserts the FIPS claims with the real probe:
  `make test-trust-bootstrap-fips` is the lane, and it executes a real P-256
  handshake against a real listener. The package also passes under
  `GOFIPS140=v1.26.0 GODEBUG=fips140=only`, the module the FIPS release
  artifact pins, with the `fips` tag that artifact is built with
  (`make test-fips`).
- **Unit** — `bootstrap_test.go`, `bootstrap_fetch_test.go`,
  `bootstrap_tofu_test.go`, `bootstrap_auto_tofu_gaps_test.go` (the auto-chain
  TOFU-exclusion behaviour has its own suite, because that is the rule most
  likely to be "simplified" by a later change), `tlsconfig_test.go`,
  `pinstore_qrdb_test.go`, `pinstore_errors_gaps_test.go`.
- **CLI** — `cmd/xkmsctl/bootstrap_{auto,dane,noise,spki,run}_test.go`.
- **Integration** — `test/integration/bootstrap`.
- **Admin read of the listener's public keys (go-xkms#632)** —
  `pkg/xkms/servicer_bootstrap_test.go` covers publish/read/clear and the
  not-enabled default. `pkg/server/bootstrap_key_report_test.go` drives a
  real `startNoiseBootstrap`/`Shutdown` cycle, checks the published hex
  matches the listener's live key, then pins that exact hex into a real
  `bootstrap.Fetch(ModeNoise)` call against the running listener — proving
  the reported value round-trips through the client's own
  `NoiseConfig`/`decodeSuiteKey` validation and completes a handshake, not
  merely that it looks like hex — and confirms `Shutdown` withdraws the
  report. `test/integration/bootstrap`'s
  `TestBootstrapShowKeys_PinsAWorkingNoiseHandshake` /
  `_PinsAWorkingP256Handshake` repeat that round trip against the real
  docker-compose server. Every transport has a success test, a
  listener-not-enabled test, and an unauthenticated/unauthorized-refusal test:
  `pkg/api/grpc/service_bootstrap_test.go` (also gRPC/Unix, which share the
  generated client), `pkg/api/rest/handlers_bootstrap_test.go` plus
  `server_bootstrap_authz_test.go` for the route-level RBAC gate,
  `pkg/api/mcp/handlers_bootstrap_test.go`, and each
  `pkg/api/transport/*/transport_test.go` for the client-side contract.
- **Fault injection** — the pin-store tests cover a changed pin, which is the
  case that must fail rather than re-pin.

Note that the DANE path needs a resolver; suites that exercise it require DNS
infrastructure and are gated accordingly.

## Observability

Set `Config.Logger`. Under `ModeAuto` each attempted mode logs its outcome,
which is the only way to tell "DANE was skipped because unconfigured" from
"DANE was tried and failed" — and those have completely different remediations.
`FetchError.Mode` carries the same information programmatically.
