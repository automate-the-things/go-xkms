# FIDO2 / CTAP2 Client — API

> **Status: NORMATIVE** · Feature: `fido2-ctap2` · Repo: `go-xkms` · Last verified: 2026-12-27

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

## This is a client-side library

`pkg/fido2` speaks CTAP2 over USB HID to a physical authenticator attached to
the machine running the code. **Its wire protocol is CTAP2, not one of the six
portfolio transports**, and it has no server surface of its own — a remote
FIDO2 endpoint would be a request to touch someone else's security key.

What appears on the six transports is (a) the WebAuthn ceremonies the relying
party serves, and (b) the FIDO2 auth factor. Both are documented elsewhere:
[`../webauthn/api.md`](../webauthn/api.md) and
[`../auth-factors/api.md`](../auth-factors/api.md).

## In-process surface

| Capability | Embedded call | Wire |
|---|---|---|
| Construct a handler | `fido2.NewHandler(cfg, enumerator)` · `NewHandlerWithLogger(...)` | — |
| List authenticators | `Handler.ListDevices()` | CTAPHID enumeration |
| Wait for insertion | `Handler.WaitForDevice(ctx)` | CTAPHID enumeration, polled every 500 ms |
| Enroll a credential | `Handler.EnrollKey(cfg)` | CTAP2 `authenticatorMakeCredential` |
| Assert + derive a key | `Handler.UnlockWithKey(cfg)` | CTAP2 `authenticatorGetAssertion` + `hmac-secret` |
| Assert + get the raw `hmac-secret` output | `Handler.DeriveHMACSecret(cfg)` | the same as `UnlockWithKey` |
| Run a WebAuthn registration | `ParseWebAuthnRegistrationOptions(optionsJSON, origin)`, then `FIDO2Handler.RegisterWebAuthn(opts)` | CTAP2 `authenticatorMakeCredential` |
| Run a WebAuthn login | `FIDO2Handler.Assert(ctx, req)` · `AssertWithOptionsAndOrigin(ctx, optionsJSON, origin)` · `AuthenticateWebAuthn(opts)` | CTAP2 `authenticatorGetAssertion` |
| Pin later ceremonies to one device | `FIDO2Handler.BindDevice(path)` | — |
| Compute the salt a browser sends for a `prf` evaluation | `WebAuthnPRFSalt(salt)` | — |
| Close the handler | `Handler.Close()` | — (each ceremony opens and closes its own device) |

Config builders: `DefaultEnrollmentConfig(userName)`,
`DefaultAuthenticationConfig(credentialID, salt)`. The salt is exactly 32 bytes.
When `EnrollmentConfig` has no salt, `EnrollKey` draws a random one and returns
it in the result.

`EnrollmentConfig`, `AuthenticationConfig`, `WebAuthnRegistrationOptions`,
`WebAuthnAuthenticationOptions` and `WebAuthnAssertionRequest` each have an
optional `PIN` (`*secure.Secret`) for a key that has a PIN set.

Device layer: `HIDDevice`, `HIDDeviceEnumerator`, `CTAPHIDDevice`,
`NewCTAPHIDDevice(device, config)`.

## The CTAP2 commands used

| Command | Package file | Purpose |
|---|---|---|
| `authenticatorGetInfo` | `ctap2.go` | capabilities, read before each ceremony: `hmac-secret` support, PIN protocol, options |
| `authenticatorMakeCredential` | `ctap2.go` | enrollment |
| `authenticatorGetAssertion` | `ctap2.go` | authentication and `hmac-secret` derivation |
| `authenticatorClientPIN` | `pinuvauth.go` | PIN token exchange for user verification |

Extension used: **`hmac-secret`**. It is what makes `UnlockWithKey` return key
bytes rather than a boolean. Authenticator data parsing — flags, signature
counter, attested credential data — is `authdata.go`.

## The related wire surfaces

For completeness, the places FIDO2 does reach the network:

| Capability | REST | gRPC / Unix | QUIC | MCP | Embedded |
|---|---|---|---|---|---|
| WebAuthn registration ceremony | `POST /api/v1/webauthn/registration/begin` · `/finish` | `BeginRegistration` · `FinishRegistration` | same as REST | excluded; see [`../webauthn/api.md`](../webauthn/api.md) | `FIDO2Service.*` |
| WebAuthn authentication ceremony | `POST /api/v1/webauthn/login/begin` · `/finish` | `BeginAuthentication` · `FinishAuthentication` | same as REST | excluded | `FIDO2Service.*` |

The SDK also exposes `sdk/go/fido2` and `sdk/go/fido2_hid.go` for callers that
want the local-device surface through the SDK rather than the package.

These packages are the other side: a software authenticator.

| Package | Purpose | Constructors and main types |
|---|---|---|
| `sdk/go/fido2/authenticator` | The authenticator, its CTAPHID handlers and its storage | `NewAuthenticator`, `Config`, `NewAuthenticatorState`, `NewCTAPHIDHandler`, `NewHIDDispatcher`, `NewInteractiveHandler`, `NewAutoGrantHandler`, `NewMemoryStorage`, `NewBackendStorage`, `NewMemoryRPPolicyStore`, `NewBackendRPPolicyStore` |
| `sdk/go/fido2/keybackend` | Where the authenticator's keys live | `FIDO2KeyBackend`, `NewBackendAdapter`, `NewCompositeBackend`, `NewTPM2AttestingBackend`, `ValidateAttestationCertificate` |
| `sdk/go/fido2/uhid` | A virtual HID device on Linux | `Open`, `Device`, `CreateConfig`, `DefaultCreateConfig` |
| `sdk/go/fido2/virtualdevice` | An in-process device for the handler | `NewNativeVirtualDevice`, `NewNativeVirtualDeviceEnumerator`, `NewBackendStorage` |

`NewAutoGrantHandler` approves every request with no user; use it only where
that is intended, such as tests.

### Refusing credentials that are not resident

`Config.RequireResidentKey` (`require-resident-key`, default `false`) makes the
software authenticator refuse a credential that is not resident:

- `authenticatorMakeCredential` without the option `rk` set to true is answered
  `CTAP2_ERR_OPERATION_DENIED` (`0x27`). The user is not asked and nothing is
  stored. The request is never changed into a resident one.
- Over CTAPHID, the keepalive status of a refused registration is "processing"
  (`0x01`), never "user presence needed" (`0x02`), so the host does not ask for
  a touch. The setting is read once for each registration, when the command
  arrives: a change made after that acts on the next one.
- Device selection is not affected. The CTAP 2.0 form, a registration with an
  empty `pinUvAuthParam`, creates no credential: it waits for a touch and then
  answers `CTAP2_ERR_PIN_NOT_SET` or `CTAP2_ERR_PIN_INVALID`, as without the
  setting. `Authenticator.MakeCredential` treats an empty `PINUVAuthParam` that
  is not nil in the same way; nil is a registration. `authenticatorSelection`
  works as before.
- Sign-in with a credential that already exists is not affected, resident or
  not.
- `NewAuthenticator` refuses the setting while `EnableResidentKey`
  (`enable-resident-key`) is false, with an error that names both settings.
- `Authenticator.SetRequireResidentKey` changes it on a running authenticator
  and refuses the same contradiction.
- The signed policy document carries it as `requireResidentKey`. A policy that
  was signed before this field existed is reported as `ErrPolicySchemaChanged`,
  not as tampered, until it is signed again.
- `virtualdevice.NativeVirtualDeviceConfig` has the same field.

Each refusal is one audit event, with the RP ID and the name of the setting.
The authenticator sends it to the logger given to `SetAuditLogger` when that
logger also has the method `LogCredentialRefused(rpID, setting string) error`.
When the method returns an error, the registration is still refused.

A refusal is also a warning in the authenticator's `Config.Logger`, with the
same two values. When `Config.Logger` is nil or drops warnings (its level is
above `WARN`), and no audit logger recorded the refusal, because none is set, it
lacks the method or the method failed, the warning goes to `slog.Default()`.
When that drops warnings too, the message is written once at the lowest of the
levels `ERROR`, `ERROR+4` and the highest possible one that either logger takes,
`Config.Logger` first. A virtual device passes its own `Logger` to the
authenticator it creates.

## Error mapping

CTAP2 status codes surface as typed Go errors; there is no HTTP mapping because
there is no HTTP. The categories are in
[`engineering.md`](engineering.md) §Error semantics. Where these do reach a
transport — through the auth factor — they collapse into a uniform 401, so a
remote caller cannot tell "no device" from "wrong PIN".

## Pagination

Not applicable. `ListDevices()` returns the devices attached to this machine.

## Versioning and deprecation

CTAP2 is a FIDO Alliance standard; version negotiation is
`authenticatorGetInfo`, not something go-xkms defines.

The CTAP 2.1 §12.5 `hmac-secret` derivation is the only one.
`hmac_secret_derivation_test.go` is the suite that keeps it honest.
