# FIDO2 / CTAP2 Client — Engineering Contract

> **Status: NORMATIVE** · Feature: `fido2-ctap2` · Repo: `go-xkms` · Last verified: 2026-12-27

## Exported surface — `pkg/fido2`

```go
type Handler interface {
	EnrollKey(config *EnrollmentConfig) (*EnrollmentResult, error)
	UnlockWithKey(config *AuthenticationConfig) ([]byte, error)
	// DeriveHMACSecret returns the raw hmac-secret output (CTAP 2.1 §12.5),
	// not a key derived from it: what LUKS slots enrolled with
	// `fido2-assert -G -h` need.
	DeriveHMACSecret(config *AuthenticationConfig) (*AuthenticationResult, error)
	ListDevices() ([]Device, error)
	WaitForDevice(ctx context.Context) (*Device, error)
	Close() error
}

type Logger interface { Printf(format string, v ...interface{}) }

type PromptWriter interface { io.Writer } // declared only; the handler does not use it

type FIDO2Handler struct{ /* implements Handler */ }

// DeriveHMACSecret returns the raw hmac-secret output, HMAC-SHA-256(CredRandom,
// salt) (CTAP 2.1 12.5): AuthenticationResult.HMACSecret (and HMACSecret2 for
// Salt2). UnlockWithKey is this output run through GenerateDerivedKey.
func (h *FIDO2Handler) DeriveHMACSecret(config *AuthenticationConfig) (*AuthenticationResult, error)

// WebAuthnPRFSalt returns SHA-256(UTF8("WebAuthn PRF") || 0x00 || salt): the
// hmac-secret salt a browser sends for a WebAuthn prf evaluation of salt.
func WebAuthnPRFSalt(salt []byte) []byte

// EnrollmentConfig.PIN and AuthenticationConfig.PIN (*secure.Secret, optional)
// authorize MakeCredential / GetAssertion with a pinUvAuthToken; the "uv"
// option is cleared, since the token is the verification (CTAP 2.1 6.1.2).

func NewHandler(config *Config, enumerator HIDDeviceEnumerator) (*FIDO2Handler, error)
func NewHandlerWithLogger(config *Config, enumerator HIDDeviceEnumerator, logger Logger) (*FIDO2Handler, error)

func DefaultEnrollmentConfig(userName string) *EnrollmentConfig
func DefaultAuthenticationConfig(credentialID, salt []byte) *AuthenticationConfig
```

Device layer (`device.go`):

```go
type HIDDevice interface           { /* raw report I/O */ }
type HIDDeviceEnumerator interface { /* device discovery */ }
type CTAPHIDDevice struct          { /* CTAPHID framing over a HIDDevice */ }
func NewCTAPHIDDevice(device HIDDevice, config *Config) (*CTAPHIDDevice, error)
```

`hid_linux.go` supplies the real enumerator; `hid_stub.go` is the non-Linux
build. Tests inject their own — `mock_test.go`.

## Linux hidraw writes

A FIDO authenticator has no numbered reports, and Linux hidraw
(`Documentation/hid/hidraw.rst`, "write()") reads the first byte of every
write as the report number. `LinuxHIDDevice.Write` (`hid_linux.go:154`)
therefore writes each 64-byte CTAPHID packet as one 65-byte report:
`hidrawUnnumberedReportID` (`0x00`, `hid_linux.go:148`) followed by the
unchanged packet, in a single `os.File` write. Without the prefix the kernel
takes the first channel ID byte as the report number, and a channel ID that
starts with `0x00` loses a byte.

- **Count.** `Write` returns the caller's byte count (`HIDPacketSize`), never
  the 65 bytes written to the node; a short or failed write returns `0` and an
  error.
- **The caller's slice is not modified**; the report is a fresh buffer.
- **Every packet carries the prefix**, the continuation packets of a
  multi-packet message as well as the init packet.
- **Reads are unchanged**: hidraw delivers the 64-byte input report with no
  prefix.
- **The prefix is a hidraw rule, not a CTAPHID one**: `CTAPHIDDevice` and the
  `HIDDevice` interface pass plain 64-byte packets, and no caller adds the
  byte itself.

Tests (`pkg/fido2/hid_linux_test.go`):

- `TestLinuxHIDDevice_WriteWithFile`: a channel ID with a leading `0x00`, the
  broadcast channel ID and a continuation packet each reach the file as
  `0x00` plus the packet.
- `TestLinuxHIDDevice_WriteCountExcludesReportID`: the returned count, the
  65-byte report, the unchanged caller slice, and a failed write's count.
- `TestLinuxHIDDevice_SendCommandPrefixesEveryPacket`: each report of a
  two-packet `sendCommand` carries the prefix.
- `TestLinuxHIDDevice_WriteReadOnlyFile`, `TestLinuxHIDDevice_Write_NilFile`:
  write errors.

The virtual device's side, `uhid.ParseOutputEvent`
(`pkg/fido2/uhid/serialize.go:140`), strips the report number again;
`TestParseOutputEventWithReportID` and `TestParseOutputEventWithReportIDNonZero`
(`pkg/fido2/uhid/serialize_test.go`) cover it.

The unit tests write to a regular file, which takes any buffer. No test writes
through a kernel `/dev/uhid` device.

Run: `go test ./pkg/fido2 -run 'TestLinuxHIDDevice_Write|TestLinuxHIDDevice_SendCommandPrefixesEveryPacket' -v`.

## `Config` (`config.go`)

`DefaultConfig` holds the defaults. `NewHandler` and `NewHandlerWithLogger`
select it for a nil `*Config`; `NewCTAPHIDDevice` does not, and needs a non-nil
one.

| Field | YAML key | Default / meaning |
|---|---|---|
| `Timeout` | `timeout` | `30s`; bound on each exchange with the key: its writes, and the wait for the answer, a touch included. A positive `Timeout` in the ceremony's own config replaces it for that ceremony once the channel is set up and `authenticatorGetInfo` has answered |
| `RetryCount` | `retry-count` | `3`; attempts `DeriveHMACSecret` and `UnlockWithKey` make in all when an attempt times out or lacks user presence; channel setup and `authenticatorGetInfo` come before the first attempt and are not retried |
| `RetryDelay` | `retry-delay` | `100ms`; delay between those attempts |
| `DevicePath` | `device-path` | pin to a specific device; empty enumerates |
| `RelyingPartyID` | `relying-party-id` | `go-xkms`; RP id recorded on credentials |
| `RelyingPartyName` | `relying-party-name` | `Go xKMS`; display name |
| `RequireUserVerification` | `require-user-verification` | `false`; require the key's built-in verification, not just presence |
| `AllowedVendors` | `allowed-vendors` | `[]uint16` USB vendor allowlist; empty = any |
| `AllowedProducts` | `allowed-products` | `[]uint16` USB product allowlist; empty = any |

`AllowedVendors`/`AllowedProducts` filter by USB identifier. That is a policy
control against unknown hardware, not a cryptographic one — a VID/PID is
asserted by the device. For a cryptographic control, verify attestation at the
relying party.

### A command that times out (`device.go`)

`CTAPHIDDevice.sendCommand` returns `ErrOperationTimeout` when `Timeout` ends.
The command takes at most `cancelWait` (500 ms) longer than `Timeout`, and a
close that follows within that time ends by the same moment. After a key that
let all of it pass unanswered, the close has up to `cancelWait` of its own.

- **A `CTAPHID_CBOR` command is cancelled first.** `CTAPHID_CANCEL` goes out on
  the command's channel (CTAP 2.1 §11.2.9.1.5), so a later touch completes
  nothing. Sending it and waiting for the cancelled command's answer take at
  most `cancelWait` together. `CTAPHID_INIT` and `CTAPHID_PING` get no cancel:
  the specification defines it for `CTAPHID_CBOR` only.
- **An answer that beats the cancel counts.** A key that completed the command
  before it processed the cancel sends that answer, and `sendCommand` returns
  it. The same holds when the write of the command's last packet has not
  returned at the timeout, and when the cancel cannot be written. Only
  `CTAP2_ERR_KEEPALIVE_CANCEL`, a transport error or no answer within
  `cancelWait` leaves the timeout.
- **The channel is used again only once the old reader has ended.** Until
  then the next command fails at once with an error that wraps
  `ErrOperationTimeout`, so no command reads the answer of an earlier one.
- **A response not read to its end retires the channel**, with or without a
  timeout: after a short packet, a packet of another channel, a first packet
  without the request's command byte or a sequence error the final response may
  still arrive, so every later command on that `CTAPHIDDevice` fails. A
  `CTAPHID_ERROR` with its one-byte code is a final response.
- **A cancel that cannot be written retires the channel**, also when the
  command's answer still arrives.
- **A stalled write gives the device up.** No packet follows it and no later
  command uses the device. If the command's last packet still goes out, a
  cancel follows it.
- **`Close` leaves the device to a stalled writer.** The device is closed once
  the write has returned and its cancel is out. A process that exits before
  then sends no cancel.
- **`Close` is bounded with or without a stalled write.** It waits until the
  device itself has closed, within the bound above, then returns an error that
  wraps `ErrOperationTimeout` and the close goes on in the background. A
  repeated `Close` waits for the same close and returns its result once there
  is one. When no command timed out, or that bound has passed and no write is
  stalled, `Close` waits at most `cancelWait` from its own start.
- **No command starts once `Close` has.** A later command fails and sends
  nothing, also while the device is still closing. The cancel that a stalled
  writer owes the key still goes out.
- **A close that fails in the background is logged once**, when it ends after a
  call has returned without its result.
- **`NewCTAPHIDDevice` owns the handle it is given.** When channel setup fails,
  it closes the handle itself and its caller must not. It does so at once also
  when the setup stalls, because no cancel is owed, and waits for that close
  within the same bound.

Tests: `pkg/fido2/operation_timeout_test.go`,
`pkg/fido2/operation_teardown_test.go`.

## Invariants

- **Every ceremony requires user presence.** There is no flag that removes it,
  and none that fabricates verification. xkey's unattended path supplies the
  gesture rather than skipping it: a scripted `xkey touch` answers the daemon's
  presence request, or a verified CTAP2 PIN stands in for the touch when the
  daemon runs with `--require-touch=false`.
- **`UnlockWithKey` and `DeriveHMACSecret` are deterministic** for a fixed
  credential, salt and user-verification state: the same inputs always yield
  the same output, and no other authenticator can produce it. That is what
  makes them usable as a key source. **User verification is an input:** CTAP
  2.1 keys the output with `CredRandomWithUV` when the assertion is
  user-verified (a PIN was supplied) and `CredRandomWithoutUV` otherwise, so a
  caller that must reproduce an output supplies a PIN every time or never.
- **A browser's prf output is the hmac-secret of the transformed salt.** To
  match a browser's WebAuthn prf evaluation of `salt`, a direct CTAP2 caller
  evaluates `WebAuthnPRFSalt(salt)`, never `salt` itself. The vectors in
  `pkg/fido2/testdata/webauthn_prf_salt_vectors.json` pin the transform; the
  Go tests and `sdk/ts` (WebCrypto, the browser computation) both check them.
- **The derived key is key material.** Never log it, never write it unprotected,
  zeroize it when done.
- **A credential is bound to its RP id.** Changing `RelyingPartyID` makes
  existing credentials unusable — the authenticator will not find them.
- **A server-supplied rpId must be covered by the caller's origin.** Every
  WebAuthn ceremony entry point (`ParseWebAuthnRegistrationOptions`,
  `RegisterWebAuthn`, `AuthenticateWebAuthn`, and the options parser behind
  `Assert`/`AssertWithOptionsAndOrigin`) runs `ValidateRPID`
  (`rpid.go:37`; called at `webauthn_attestation.go:329,402`,
  `webauthn_assertion.go:195,314`) before the authenticator is touched: the
  rpId must equal the origin's host or be a registrable-domain suffix of it
  (WebAuthn L2 §5.1.3 step 8, §5.1.4.1 step 7). A suffix that is itself a
  public suffix (`com`, `co.uk`, `github.io`, per `golang.org/x/net/publicsuffix`)
  or any suffix of an IP-literal host is refused (`rpid.go:63`). The origin is
  required and is never derived from the rpId: an empty origin fails with
  `ErrOriginRequired`.
- **`WaitForDevice` respects context cancellation**; it enumerates every 500 ms
  and does not spin.
- **Every ceremony closes the HID handle it opened**, on success and on failure.
  A leaked handle blocks the next open on some platforms. `Close()` has nothing
  left to release and returns nil.
- **Concurrency.** A `FIDO2Handler` drives one device at a time; the CTAPHID
  channel is not multiplexed. Do not share a handler across concurrent
  ceremonies.

## The `hmac-secret` derivation (CTAP 2.1 §12.5)

`HMACSecretExtension.deriveSecretCTAP2` (`hmac_secret.go:197`) runs the
exchange:

1. `EstablishPINUVAuthSession` (`pinuvauth.go:595`) fetches the
   authenticator's key agreement key and derives the PIN/UV auth shared secret
   by ECDH. `PINUVAuthProtocolVersion` (`pinuvauth.go:581`) picks protocol two
   when `authenticatorGetInfo` advertises it, protocol one otherwise.
2. The salt (or `Salt` ‖ `Salt2`) is encrypted under that secret (`saltEnc`),
   authenticated (`saltAuth`), and sent with the platform key and protocol
   version as the `hmac-secret` input of `authenticatorGetAssertion`.
3. `hmacSecretOutput` (`hmac_secret.go:280`) finds the encrypted output in the
   CBOR extension map that ends the authenticator data.
   `ParseAuthDataExtensions` (`authdata.go:124`) honours the ED and AT flags
   (`authdata.go:133,138`) and measures the attested credential data instead of
   assuming a fixed offset. It then decrypts the output and checks its length
   against the salts.

`DeriveHMACSecret` returns the 32-byte output as `HMACSecret`, and the second
32 bytes as `HMACSecret2` when `Salt2` was set. `UnlockWithKey`
(`fido2.go:231`) uses only `HMACSecret`: it runs it through
`GenerateDerivedKey` (`hmac_secret.go:382`), two domain-separated SHA-256
digests concatenated into a 64-byte key, and clears the raw output.

Any failure to get the genuine output is a typed error and returns no key:
`ErrInvalidExtensions` (`types.go:78`) for a malformed extension map,
`ErrHMACSecretMissing` (`types.go:95`) when there is no `hmac-secret` entry,
and `ErrHMACSecretOutputInvalid` (`types.go:96`) for a wrong type, a failed
decryption or a wrong length.

## Error semantics

Typed errors throughout. The categories a caller must distinguish:

| Category | Meaning | Caller's move |
|---|---|---|
| no device found (`ErrNoDeviceFound`) | nothing enumerated, or the allowlist excluded everything | prompt to insert; check udev permissions |
| user-presence timeout (`ErrOperationTimeout`) | nobody touched the key | retry with a prompt |
| PIN required (`ErrPINRequired`) | the key has a PIN and the request carried none | collect the PIN and pass it in the ceremony config |
| invalid option (`ErrInvalidOption`) | built-in verification was asked of a key that has none | pass a PIN instead |
| PIN invalid (`*PINAttemptsError`, which wraps `ErrInvalidPIN`) | wrong PIN | surface its `Retries` — the key blocks the PIN (`ErrPINBlocked`) when none is left |
| credential not found (`ErrCredentialNotFound`) | wrong RP id, or the credential is not on this key | do not retry blindly |
| `ErrOriginRequired` / `ErrInvalidOrigin` / `ErrRPIDOriginMismatch` | no origin, a malformed one, or a server rpId the origin does not cover | supply the real origin; a mismatch is a hostile or misconfigured relying party — do not retry |
| CTAP protocol error | transport or firmware level | not retried by the handler; report it |

**Fail closed:** an absent device, a timed-out touch, a failed PIN or a missing
credential all return an error. Nothing degrades to a software key.

## Configuration

Injected as `*Config` at handler construction. `xkmsctl fido2` starts from
`DefaultConfig` and sets fields from its flags (`--rp-id`, `--rp-name`,
`--timeout`, `--device`, `--user-verification`). No go-xkms binary reads this
struct from a configuration file; the YAML keys are for a host that does.

`DerivationModeCTAP2` (CTAP 2.1 §12.5) is the only `hmac-secret` derivation
mode.

## Persistence

None. `EnrollmentResult` carries the credential id and public key back to the
caller; storing them is the caller's job — the auth factor stores them in
go-qrdb's user store, xkey stores them locally.

## Test strategy

- **Unit** — `fido2_test.go`, `ctap2_test.go`, `authdata_test.go`,
  `device_test.go`, `device_edge_cases_test.go`, `hmac_secret_test.go`,
  `hmac_secret_derivation_test.go` (pins the CTAP2 derivation against the
  authenticator simulator), `hid_linux_test.go`, `coverage_test.go`,
  `coverage_boost_test.go`.
- **Mock device** — `mock_test.go` supplies a `HIDDeviceEnumerator`, so the
  whole ceremony path runs with no hardware.
- **Integration** — `test/integration/fido2` (an in-process virtual
  authenticator; a real key with the build tag `yubikey_hardware`),
  `test/integration/webauthn-browser`, `test/integration/logins`.
- **Fault injection** — `device_edge_cases_test.go` covers short reads, framing
  errors and disconnects mid-ceremony.

## Observability

`Logger` is a minimal `Printf` interface. The handler writes the touch prompt
("Please touch your security key...") and its retries to it, not the CTAP
traffic. `NewHandler` discards them; `NewHandlerWithLogger` sends them to the
caller. Without a prompt of its own or a logger, a ceremony that is waiting for
a touch looks like a hang.
