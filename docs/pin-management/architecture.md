# PIN Management — Architecture

> **Status: NORMATIVE** · Feature: `pin-management` · Repo: `go-xkms` · Last verified: 2026-12-27

## The problem

Hardware credentials are gated by PINs, and every kind of hardware gates them
differently. A TPM has hierarchy passwords and a dictionary-attack lockout with
its own recovery rules. A PKCS#11 token has a security-officer PIN and a user
PIN and a retry counter that ends in a permanently bricked token. Software has
neither.

go-qrdb defines the `PINBackend` interface — one vocabulary for "set, change,
verify, lockout" — and has zero hardware coupling. This feature is go-xkms
supplying the hardware implementations behind it, plus the logic that picks one.

## Shape chosen: selection by availability, in a declared preference order

`pkg/pinselect.Select(cfg) (qrdbsdk.PINBackend, error)` walks a preference list
and returns the first backend whose device is actually present:

```go
var DefaultPreference = []qrdbsdk.PINStrategyID{
	qrdbsdk.PINStrategyTPM2,
	qrdbsdk.PINStrategyPKCS11,
	qrdbsdk.PINStrategySoftware,
}
```

TPM first, then a PKCS#11 token, then software. `Config.TPM` and
`Config.PKCS11` are optional — nil means "this environment has no such device"
— and `Config.Software` is **required**, so with the default preference `Select`
resolves unless the software provider's storage cannot be opened. It logs one
line naming the strategy it chose.

xkmsd calls `pinselect.Resolve`, which adds a record. The first start chooses
with `Select`, or builds the backend that `pin.strategy` names, and writes the
choice to `<datastore.path>/pin/strategy`. Later starts build exactly the
recorded backend. A recorded backend that is not available stops the start; it
is never replaced by another one.

Rejected alternatives:

- **Requiring an explicit backend per deployment.** Rejected as the default: the
  same image ships to a node with a TPM and a laptop without one, and a
  hard-coded choice fails on one of them. `pin.strategy` can still name one.
- **Probing at every operation.** Rejected: a TPM or token probe costs a session
  and can advance a lockout counter.
- **Falling back once a backend governs.** Rejected: a recorded or explicitly
  configured backend that cannot answer is an error, not a downgrade to
  software.

## Component boundaries

| Piece | Package | Owner |
|---|---|---|
| `PINBackend` interface, `PINStrategyID`, `PINLockoutStatus`, `ErrPINNotSet` | `go-qrdb/sdk/go` | **go-qrdb** |
| Backend selection | `pkg/pinselect` | go-xkms |
| TPM2 PIN backend | `pkg/pintpm2` | go-xkms |
| PKCS#11 PIN backend | none here; `pinselect.PKCS11Provider` is the seam | the composer |
| Software PIN backend | `go-qrdb` | **go-qrdb** |
| PIN methods and tenant check | `pkg/xkms/servicer_pin.go` | go-xkms |
| Wire surface | `pkg/api/rest/handlers_pin.go`, `pkg/api/grpc/service_pin.go`, `pkg/api/mcp/handlers_pin.go` | go-xkms |

xkmsd hands the backend to its service with `XKMSService.SetPINManager`. A host
that mounts the API module supplies its own with
`xkms.WithServiceModulePINBackend` (`sdk/go`).

## The TPM2 backend is deliberately asymmetric

`pkg/pintpm2.TPM2Backend` is not a generic PIN store. Reading its methods tells
you the model:

```go
func (b *TPM2Backend) Strategy() qrdbsdk.PINStrategyID { return qrdbsdk.PINStrategyTPM2 }
func (b *TPM2Backend) SetSOPIN(_, _ string) error      { return qrdbsdk.ErrPINNotSet }
func (b *TPM2Backend) ChangeSOPIN(_, _ string) error   { return qrdbsdk.ErrPINNotSet }
func (b *TPM2Backend) VerifySOPIN(_ string) error      { return qrdbsdk.ErrPINNotSet }
func (b *TPM2Backend) SOPINSet() bool                  { return false }
```

**There is no SO PIN on the TPM2 backend.** The TPM's administrative
authorization is its hierarchy passwords — endorsement, lockout, owner — held by
the platform, not by a PIN the KMS sets. Returning `ErrPINNotSet` says exactly
that, rather than pretending an SO PIN exists and silently doing nothing.

The user PIN is real: `SetUserPIN`, `ChangeUserPIN`, `VerifyUserPIN`,
`UserPINSet()`, and a `PlatformAuthProvider` seam
(`pkg/pintpm2/providers.go`) that supplies the platform authorization.
`IsInitialized()` reports `platformStore.IsProvisioned()` — the backend is only
usable once the platform is provisioned.

Two further capabilities are TPM-specific: `GetLockoutStatus()` reflects the
TPM's dictionary-attack state, `ResetLockout(lockoutAuth)` clears it using the
TPM's lockout authorization, and `VerifyFIDO2Hash(hash []byte)` supports the
FIDO2-derived unlock path.

## Data flow

```
composition (xkmsd):
  pinselect.Resolve(ResolveConfig{TPM: …, Software: …, PINDir: …, Strategy: …})
    → the recorded backend, else the configured one, else Select's choice
    → records the strategy on the first start
    → logs "PIN manager initialized  strategy=<id>"
    → XKMSService.SetPINManager(backend)

operation:
  xkmsctl pin user-set   →  POST /api/v1/pin/user/set
    → XKMSService.SetUserPIN → PINBackend.SetUserPIN
      → TPM2: platform auth; software: local store
```

## Trust boundaries

- **A PIN is never logged, echoed, or put on a command line by design.** Every
  `xkmsctl pin` flag accepts `-` to read stdin, and prompts when omitted, except
  `so-set --current-pin`, which takes a literal value only. The literal-value
  form exists for automation and puts the PIN in shell history.
- **Lockout is a real, sometimes terminal, state.** A PKCS#11 token that
  exhausts its retry counter is permanently unusable. `GetLockoutStatus` is not
  informational decoration.
- **The lockout after wrong PINs is per backend.** A backend that has a lockout of
  its own is the mechanism for its PIN: go-xkms counts nothing there and sets no
  number. The software store's lockout is a software one, built once, in go-qrdb's
  software PIN backend; go-xkms adds no count of its own to it. There is no setting for the number of wrong PINs.

  | Who checks the PIN | Who limits wrong PINs | What go-xkms does |
  |---|---|---|
  | a TPM | the TPM. The user PIN is the authorization of a storage key under dictionary-attack protection | reads the counter, the limit and the recovery time and shows them; resets the counter with the lockout authorization. It never sets the TPM's limits: they are the ones the TPM has |
  | a PKCS#11 token | the token | passes the token's refusal on. It sets no limit and reads no counter |
  | a FIDO2 security key | the key | reads the attempts left and shows them after a wrong PIN |
  | go-xkms's software store | go-qrdb's software PIN backend (go-qrdb#3733): five wrong PINs in a row lock the PIN, and each further wrong PIN doubles the lock, up to one hour | passes the first lock down, `pin.lockout_duration` (#4420): five minutes unless set, from one minute to one hour; a value outside is refused at start. It counts nothing |
  | go-xkms's own PKCS#11 module | the module: three wrong PINs in a row, for the user PIN and for the Security Officer PIN | the number is fixed |
  | go-xkms's own FIDO2 authenticator | the authenticator: eight by default, for the PIN and for the Security Officer PIN | eight is the most CTAP allows |

  The key backends (`pkg/backend`, `pkg/keyprovider`) and the case each is:

  | Key backend | PIN | Lockout |
  |---|---|---|
  | `tpm2` | the user PIN | the TPM's dictionary-attack lockout |
  | `pkcs11` | the user PIN and the Security Officer PIN of the token, module or card | the token's own PIN counter |
  | `phone` | the PINs of the phone, which the phone checks | the phone's own; go-xkms passes the refusal on |
  | `software`, `symmetric`, `quantum`, `frost`, the PKCS#8 store | none of their own. A PIN in front of them is the PIN service's | that of the PIN service's backend: the TPM's, the token's or the software lockout |
  | `imxedgelock` | none | none |
  | `awskms`, `gcpkms`, `azurekv`, `vault` | none: the service authenticates go-xkms by its credentials | none |

- **`ResetLockout` requires the lockout authorization**, which is a different
  and higher credential than the user PIN.
- **The selected strategy is a security property.** A deployment that expected
  TPM2 and got software has a much weaker PIN store. The startup log line names
  the strategy, and `pin.strategy: tpm2` refuses any other.
- **`VerifyFIDO2Hash` accepts a hash, not a PIN.** It exists so a FIDO2-derived
  secret can stand in for the PIN; whatever produces that hash inherits the
  PIN's authority.

## What this feature deliberately does not do

- **It does not define the `PINBackend` interface.** That is go-qrdb's; go-xkms
  implements it for the TPM.
- **It does not unify PINs across subsystems.** See the note below.
- **It does not store PINs itself.** Each backend delegates to its device or to
  qrdb's software store.

## Links between PIN stores

There is no coordinator that changes the PIN of several subsystems at once.
The PIN code is `pkg/pinselect`, `pkg/pintpm2`, `pkg/xkms/servicer_pin.go`, and
the virtual authenticator's PIN state. The one cross-subsystem link is the
`UnifiedPIN` setting (`pkg/fido2/authenticator/config.go:468-476`). It mirrors
the host user PIN into the FIDO2 authenticator's CTAP2 PIN hash and does not
touch PKCS#11 or file PINs. Within the authenticator, a FIDO2 PIN set before the
SO PIN is configured sets `PINSyncPending`
(`pkg/fido2/authenticator/types.go:172-174`), and the next SO unlock wires it to
the CMK (`pkg/fido2/authenticator/key_manager.go:471-482`). Both are documented in
[`go-xkey/docs/virtual-authenticator/`](https://github.com/automate-the-things/go-xkey/blob/main/docs/virtual-authenticator/architecture.md).
