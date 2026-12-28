# PIN Management — API

> **Status: NORMATIVE** · Feature: `pin-management` · Repo: `go-xkms` · Last verified: 2026-12-27 (#1227)

Transport shapes: [`../key-management/api.md`](../key-management/api.md)
§"How the six transports are shaped".

PIN routes are registered under `/api/v1/pin` with `RouteAuthPermission`: an
authenticated identity that also holds the route's `pin:*` permission when RBAC
is enabled. Setting, changing, or resetting the lockout of a PIN needs
`pin:write`; verifying a PIN or reading the lockout counters needs `pin:read`.
These are the pairs gRPC enforces for the same RPCs, so REST, QUIC (which
serves the REST router), and gRPC/Unix demand the same grant. A caller without
the grant receives `403` before the PIN is ever compared, so an authenticated
session alone cannot drive the token's retry counter. Admin and Owner
hold both permissions by default. MCP gates the same eight methods (`xkms.setSOPIN` and
siblings) with the same `pin:read` / `pin:write` pairs when RBAC is enabled.

## Go SDK PIN generation

The Go SDK's `xkms.GeneratePIN(length, policy)` generates a PIN locally using
`crypto/rand`. Pass a nonempty combination of `PINPolicyUppercase`,
`PINPolicyLowercase`, `PINPolicyDigits` and `PINPolicySymbols` to require each
selected ASCII character class and allow only characters from those classes.
The symbol class is `!@#$%^&*()-_=+?.`. The length must be at least the number
of selected classes and at most 128 characters. Unknown policy bits, empty
policies and lengths outside this range return an error.

For setup wizards, use `xkms.GeneratePIN(16, xkms.PINPolicyAll)` for an SO PIN
and `xkms.GeneratePIN(12, xkms.PINPolicyAll)` for a User PIN.
Every PIN satisfying the length and policy has equal probability, and
generation retries candidate draws until the policy is satisfied or the
random source fails.

## Capability matrix

| Capability | REST | gRPC / Unix (`KeystoreService.`) | QUIC (HTTP/3) | MCP | Embedded (`PINService.`) | Permission |
|---|---|---|---|---|---|---|
| Set SO PIN | `POST /api/v1/pin/so/set` | `SetSOPIN` | same as REST | `xkms.setSOPIN` | `SetSOPIN` | `pin:write` |
| Change SO PIN | `POST /api/v1/pin/so/change` | `ChangeSOPIN` | same as REST | `xkms.changeSOPIN` | `ChangeSOPIN` | `pin:write` |
| Verify SO PIN | `POST /api/v1/pin/so/verify` | `VerifySOPIN` | same as REST | `xkms.verifySOPIN` | `VerifySOPIN` | `pin:read` |
| Set user PIN | `POST /api/v1/pin/user/set` | `SetUserPIN` | same as REST | `xkms.setUserPIN` | `SetUserPIN` | `pin:write` |
| Change user PIN | `POST /api/v1/pin/user/change` | `ChangeUserPIN` | same as REST | `xkms.changeUserPIN` | `ChangeUserPIN` | `pin:write` |
| Verify user PIN | `POST /api/v1/pin/user/verify` | `VerifyUserPIN` | same as REST | `xkms.verifyUserPIN` | `VerifyUserPIN` | `pin:read` |
| Lockout status | `GET /api/v1/pin/lockout` | `GetLockoutStatus` | same as REST | `xkms.getLockoutStatus` | `GetLockoutStatus` | `pin:read` |
| Reset lockout | `POST /api/v1/pin/lockout/reset` | `ResetLockout` | same as REST | `xkms.resetLockout` | `ResetLockout` | `pin:write` |

**Every transport delegates to `XKMSService`'s own `SetSOPIN` / `SetUserPIN`
/ `ChangeSOPIN` / `ChangeUserPIN` / `VerifySOPIN` / `VerifyUserPIN` /
`GetLockoutStatus` / `ResetLockout`** and none holds the PIN backend, so
behaviour, including the backend-dependent table below, is identical across
all transports. Before go-xkms#1227 REST called its own `PINManager` and
gRPC a package-level backend that production never set.

Handlers: `pkg/api/rest/handlers_pin.go`,
`pkg/api/grpc/service_pin.go`, `pkg/api/mcp/handlers_pin.go`.

## Platform scope

The PINs guard the platform's own token, so every method is refused to a
tenant-scoped caller -- a tenant-local Admin whose self-scoped `pin:*` grants
pass the RBAC gate included -- before the PIN backend is touched
(`pkg/xkms/servicer_pin.go:46,58,70,82,94,106,118,146`, go-xkms#1227). A
refused attempt does not reach the backend, so it does not count toward the
lockout. The answer is the one a missing tenant gets: REST `404`
(`pkg/api/rest/handlers_pin.go:352`), gRPC `NotFound` and MCP
`JSONRPCCodeNotFound` (`pkg/api/apierrors/tables.go:189`).

## Backend-dependent behaviour

The same route does different things depending on which backend `pinselect`
chose at startup. This is the most important thing on this page for a client
author:

| Route | software | **tpm2** |
|---|---|---|
| `pin/so/set` | sets; `ErrPINAlreadySet` when one is set and no current PIN is given | **`ErrPINNotSet`** |
| `pin/so/change` | changes | **`ErrPINNotSet`** |
| `pin/so/verify` | verifies | **`ErrPINNotSet`** |
| `pin/user/set` | sets once, authorized by the SO PIN; then `ErrPINAlreadySet` | checks the new PIN against the Platform SRK's auth value; does not use `so_pin` |
| `pin/user/change`, `pin/user/verify` | works | works |
| `pin/lockout` | zero values, no counter | TPM dictionary-attack state |
| `pin/lockout/reset` | no effect | needs the TPM's **lockout authorization**, not the user PIN |

xkmsd has these two backends. A PKCS#11 backend is possible only in a process
that supplies its own to `pinselect`.

A client cannot assume the SO routes work. The correct handling of
`ErrPINNotSet` on `/pin/so/*` is "this backend has no SO PIN", not "the PIN has
not been configured yet" — the name is qrdb's and reads ambiguously here.

## Request and response schemas

Go types in `pkg/api/transport/types.go`: `SetSOPINRequest`,
`SetUserPINRequest`, `ChangeSOPINRequest`, `ChangeUserPINRequest`,
`VerifySOPINRequest`, `VerifyUserPINRequest`, `ResetLockoutRequest`, and
`LockoutStatusResponse`. Protobuf counterparts in `xkms.proto`.

`LockoutStatusResponse` wraps `qrdbsdk.PINLockoutStatus` — whether the device is
locked out, and where its retry counter stands: `failed_attempts`,
`max_attempts`, `is_locked`, `lockout_until` (omitted when empty) and
`recovery_seconds`.

`so_pin` is required on `pin/user/set` and `pin/lockout/reset` on every backend.
The two verify routes take `{"pin": "…"}`.

**PIN values are request fields and never appear in a URL, a query string, or a
response.** Nothing in this feature echoes a PIN back.

## Status and error mapping

| Condition | REST | gRPC / Unix |
|---|---|---|
| success | 200 | `OK` |
| caller lacks the route's `pin:*` permission | 403 | `PermissionDenied` |
| a required field is missing | 400 | `InvalidArgument` |
| `ErrPINInvalid`, `ErrInvalidCurrentPIN`, `ErrSOPINRequired` | 401 | `Unauthenticated` |
| `ErrPINNotSet` (no such PIN, or none on this backend) | 400 | `FailedPrecondition` |
| `ErrPINTooShort` (under 6 characters) | 400 | `InvalidArgument` |
| `ErrPINAlreadySet` | 409 | `AlreadyExists` |
| `ErrPINLocked` | 429 | `ResourceExhausted` |
| `ErrPINStateCorrupted` | 500 | `DataLoss` |
| tenant-scoped caller (platform scope) | 404 | `NotFound` |
| no PIN backend composed on the service | 503 | `Unavailable` |
| anything else, a TPM fault included | 500 | `Internal` |

The error names are go-qrdb's (`qrdbsdk`). On the TPM2 backend, a wrong PIN on
verify or change is `*PINInvalidWithStatusError` and a locked TPM is
`*PINTPMLockedError`. These types do not match the errors above, so the answer is
500 / `Internal`. Read `pin/lockout` to see whether the TPM is locked.

## Pagination

Not applicable.

## Versioning and deprecation

`/api/v1/pin/*`, gRPC package `xkmsv1`. Nothing deprecated.

Note for future work: the SO routes' behaviour is backend-dependent rather than
versioned. If a future backend gains an SO PIN, no wire change is needed — but
existing clients that special-cased `ErrPINNotSet` for TPM2 will need to stop.
