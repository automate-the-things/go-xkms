# Init Ceremony — Engineering

> **Status: NORMATIVE** · Feature: `init-ceremony` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface (`pkg/init`)

- `CeremonyCA`, `CAAdapter`, `NewCAAdapter(xkmsCA, trustDomain)` —
  `ca_adapter.go`; implements go-qrdb's `CertProvider` / `CertSigner` seams.
- `SPKIPin(cert)` — `ceremony.go`; the SPKI SHA-256 pin written to
  `spki-pin.txt`.
- `AdminEnrollmentConfig`, `NewAdminFactorRegistry`, `PreflightAdminFactors`,
  `EnrollAdminFactors` — `admin_enrollment.go`.
- `AdminEnrollmentContext`, `NewAdminEnrollmentParams` — `admin_factors.go`.
- `ThresholdInitializer`, `ThresholdOptions`, `ThresholdStatus`,
  `ThresholdRegistry`, `NoopThresholdInitializer` — aliases of the go-qrdb
  types.

## Invariants

- A planned factor that cannot succeed (no security key attached) fails in
  preflight, before any state changes, with go-qrdb's
  `*AdminFactorUnavailableError`. This covers a planned `fido2` factor with
  no `FIDO2Handler` (reason `fido2.NoHandlerReason`): the init ceremony has
  no browser, so the registry always wires the local CTAP2 ceremony, never
  the browser-path factor that reports itself available.
- `xkmsd init --admin-factor` accepts only the factors init can enroll, `mtls`
  and `fido2`. Any other value, an empty entry included, is refused while the
  flag is parsed. The default `mtls` applies only when the flag is not given.
- A planned `fido2` factor needs `webauthn.rp_id`, the only setting the server
  reads its relying party ID from. When it is empty, init refuses before any
  state changes.
- `ca-bundle.pem` and `spki-pin.txt` belong to the CA that signed the
  administrator's client certificate. They serve client authentication only:
  the server's own certificate comes from the server's own CA.
- First boot is idempotent: `xkmsd run`'s own first boot is a no-op afterwards.
- The node is always closed before `xkmsd init` returns.
- Holder certificates carry the registered subject and, as the only SAN, the
  tenant's SPIFFE ID, never the CSR's names.

## Errors

Typed, in `pkg/init/errors.go`: `ErrNoLocalFIDO2Ceremony`,
`ErrPasskeyRPIDRequired`, `ErrAdminCertRequired`, `RandomSourceError`,
`AdminKeyGenerationError`, `ErrNilSignOptions`, `ErrNoSPIFFETrustDomain`, plus the threshold sentinels
re-exported from go-qrdb. The driver wraps its failures in
`cmd/xkmsd` `WrappedError` with `ErrFirstBootFailed`,
`ErrAdminCredentialPersistFailed`, `ErrAdminUserResolveFailed`,
`ErrUserAuthFactorsUnavailable`.

## Configuration

`xkmsd init` reads the daemon config (`--config`) for storage, seal and
relying-party settings (`webauthn.rp_id`), and `XKMS_SO_PIN`,
`XKMS_BARRIER_STRATEGY` and `XKMS_PASSKEY_PIN`. See [cli.md](cli.md).

## Tests

`go test ./pkg/init/ ./cmd/xkmsd/` covers the CA adapter, SPKI pin, factor
enrollment, the bootstrap driver and flag validation. The persistence across a
restart is covered by `test/integration/initceremony`.
