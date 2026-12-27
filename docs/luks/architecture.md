# LUKS (root module) — Architecture

> **Status: NORMATIVE** · Feature: `luks` · Repo: `go-xkms` · Last verified: 2026-12-27

## Scope

`pkg/luks` is the root go-xkms module's LUKS support, and — as of
go-xkms#917 — the **single** LUKS implementation in this repository. It has
four parts:

1. **Volume lifecycle** — `Manager`, `VolumeConfig`, `Executor`
   (`pkg/luks/manager.go`, `pkg/luks/config.go`): a FIPS-aware state machine
   for creating, unlocking, mounting, unmounting and locking one LUKS
   container, delegating the actual disk operations to an `Executor`.
2. **Production `Executor`** — `LibExecutor` (`pkg/luks/executor.go`): the
   `go-luks2`-backed implementation of that seam. There is now exactly one
   production `Executor` in the stack; nothing else drives `cryptsetup`,
   `dmsetup`, loop devices or mounts.
3. **TPM 2.0 passphrase sealing** — `TPMSealer` (`pkg/luks/tpm.go`): seals
   and unseals a random LUKS passphrase against a TPM 2.0, parented to
   either go-xkms's own Platform SRK or the TCG Shared SRK (`SealParent`,
   `pkg/luks/config.go`).
4. **Key release** — `ReleaseProvider`, `FormatWithRelease`,
   `UnlockWithRelease`, `ActivateWithRelease`, `RotateRelease`
   (`pkg/luks/keyrelease.go`, `pkg/luks/policy.go`): a volume opened with a
   keyslot credential that attested key release hands out on the node's
   evidence. It has its own page:
   [`../luks-key-release/README.md`](../luks-key-release/README.md).

The first three are re-exported by `sdk/go/luks` (`sdk/go/luks/luks.go`),
the only way any other module — including `xkey` — is allowed to reach this
package. `sdk/go/luks` does not re-export the key release part.

## Why the package exists

LUKS volume software needs two things a plain `cryptsetup` wrapper doesn't
give you: a KDF choice that respects the process's FIPS 140 policy, and (for
unattended systems) a way to protect the passphrase itself without a human
typing it in — hence the TPM sealer. Before go-xkms#917, this logic existed
twice: once here as an untested state machine with no production `Executor`,
and once in `go-xkey/pkg/luks` as a complete, working implementation driving
`github.com/jeremyhahn/go-luks2` directly. go-xkms#917 collapsed that into
one implementation, here, built on `go-luks2`; `xkey` now consumes it
through `sdk/go/luks` and keeps only what is genuinely desktop-specific
(privilege-drop chown after mount, secure wipe of a retired container — see
"Neighboring packages named luks" below).

## Volume lifecycle: `Manager` + `Executor`

`Manager` (`pkg/luks/manager.go`) tracks mount/unlock state with
`sync/atomic` (`mounted`, `unlocked` fields, lock-free reads via `IsMounted`/
`IsUnlocked`) and validates every request against that state before it
reaches disk:

- `Create` rejects `sizeBytes <= 0` (`ErrInvalidSize`) and an empty
  passphrase (`ErrEmptyPassphrase`) before calling the executor.
- `Unlock` rejects an empty passphrase, and `ErrAlreadyUnlocked` if the
  volume is already unlocked, before calling the executor.
- `Lock` rejects with `ErrNotUnlocked` if the volume is not currently
  unlocked, then clears both `unlocked` and `mounted` state on success.
- `Mount` rejects with `ErrNotUnlocked` if the volume is not unlocked and
  `ErrAlreadyMounted` if it is already mounted, then sets `mounted` on
  success.
- `Unmount` rejects with `ErrNotMounted` if the volume is not currently
  mounted, then clears `mounted` on success.

`Executor` (`pkg/luks/manager.go`) is the seam: "Production implementations
call cryptsetup, dmsetup, and mount; test code supplies lightweight mocks."
It declares `Create`, `Unlock`, `Lock`, `Mount`, `Unmount`, `IsMounted`,
`IsUnlocked`. `Executor.IsMounted`/`IsUnlocked` are live kernel queries an
implementation can use to reconcile state; `Manager` does not call them
itself (its own `IsMounted`/`IsUnlocked` report only the atomic bookkeeping
— see "What `Manager` does not do" below). A caller that wants the kernel's
own ground truth without a `Manager` calls `Executor.IsMounted`/`IsUnlocked`
directly, or the package-level `IsMounted`/`IsUnlocked`/`IsLUKSVolume`
functions (`pkg/luks/executor.go`), which is exactly what `xkey.Volume` does
(see "Neighboring packages" below).

### `Manager` is per-process, not per-host

`Manager`'s atomic state starts at zero every time one is constructed. That
fits a long-lived daemon (one `Manager` built once at startup, held for the
process's life) but not a one-call-per-invocation CLI: a fresh `Manager`
constructed for a second command has no memory of the first command's
`Unlock`. Callers in that second shape — `xkey.Volume` is the only one today
— talk to an `Executor` directly and derive "already unlocked" / "already
mounted" from the kernel via `IsMounted`/`IsUnlocked`, not from a `Manager`.

### `LibExecutor` — the production `Executor`

`LibExecutor` (`pkg/luks/executor.go`) is built on
`github.com/jeremyhahn/go-luks2`, now a direct dependency of the root
`go-xkms` module (`go.mod`). It is the one implementation of the `Executor`
seam in this repository:

- `Create` formats a new LUKS2 container: creates the sparse container file
  (`O_EXCL`, so a concurrent `Create` cannot race past the existence check),
  attaches a loop device (`loop.Attach`), formats (`luks2.Volume.Format`,
  with `VolumeConfig.KDF`/`PBKDFIterTime` passed through as
  `luks2.KDFParams.Type`/`IterTime`), unlocks long enough to create a
  filesystem with the label `xkms` (`filesystem.Make`), then locks and
  detaches the loop device. The container is left locked.
- `Unlock` attaches a loop device to the container file and opens the LUKS
  mapping (`luks2.Volume.Unlock`, then `dmcrypt.Activate`). **dm-crypt maps
  a block device, and a file-backed container has none until one is attached — this loop-device
  attach/detach is the production behavior go-xkms#917 added**; the state
  machine in `Manager` has no opinion about it, and the old, untested
  `Executor` seam never implemented it.
- `Lock` closes the mapping (`dmcrypt.Deactivate`) and detaches whatever loop
  device `loop.Find` resolves for the container file — not a
  loop device cached from `Unlock`, so `Lock` works correctly even called
  from a different `LibExecutor` instance (or process) than the one that
  ran `Unlock`.
- `Mount`/`Unmount` wrap `filesystem.Mount`/`filesystem.Unmount`. `Mount`
  creates the mount point if it is missing and finds the mapping with
  `dmcrypt.Lookup`. `Mount` re-asserts
  `0700` on the mount point after mounting (a freshly formatted ext4 root
  inode defaults to `0755`), unmounting on a failed `chmod` rather than
  leaving a world-listable volume mounted.
- Every `Create`/`Unlock` runs `EnsureKeyringAvailable` (`pkg/luks/keyring.go`)
  first: go-luks2 hands dm-crypt the volume key by kernel-keyring
  reference, so a container that blocks `add_key`/`keyctl`/`request_key`
  (Docker's default seccomp profile does) must be refused before a loop
  device is attached or a container file is created, not after.
- `Create` and `Unlock` move the passphrase into a `go-enclave` handle in
  locked memory before go-luks2 sees it, and destroy the handle when they
  return. The handle counts against the process's locked-memory budget; when
  the budget refuses it, the operation is refused (`"protect_passphrase"`).

The packages named here (`loop`, `luks2`, `dmcrypt`, `filesystem`) are
go-luks2's `pkg/` packages.

Errors from every step are a typed `*ExecutorError{Operation, Path, Err}`
(`pkg/luks/errors.go`), named by the step that failed (`"stat"`,
`"protect_passphrase"`, `"destroy_passphrase"`, `"create_dir"`,
`"create_file"`, `"truncate"`, `"close_file"`, `"setup_loop"`,
`"luks_format"`, `"luks_unlock"`, `"create_fs"`, `"luks_lock"`,
`"find_loop"`, `"detach_loop"`, `"create_mountpoint"`, `"lookup_mapping"`,
`"mount"`, `"chmod_mountpoint"`, `"unmount"`), with cleanup failures joined in via `errors.Join` rather than discarded.

### What `Manager` does not do

`Manager.IsMounted` and `Manager.IsUnlocked` report internal `atomic.Bool`
state only, driven exclusively by `Mount`/`Unmount`/`Unlock`/`Lock`
succeeding — never by asking the executor or the OS. `Manager` never calls
`Executor.IsMounted`/`Executor.IsUnlocked`.

### FIPS-aware KDF selection

`VolumeConfig.SetDefaults` fills an empty `KDF` via `DefaultKDF()`, which
checks the Go standard library's own FIPS state:

```go
func DefaultKDF() KDFType {
	if fips140.Enabled() {
		return KDFPBKDF2
	}
	return KDFArgon2id
}
```

`crypto/fips140.Enabled()` is the same stdlib signal used across go-xkms —
this package keeps no separate approved-algorithm list of its own.
Argon2id is the non-FIPS default (memory-hard, stronger brute-force
resistance); PBKDF2-HMAC-SHA256 is substituted in FIPS mode because Argon2
is not FIPS-approved (go-xkms#21).

## TPM 2.0 passphrase sealing: `TPMSealer`

`TPMSealer` (`pkg/luks/tpm.go`) seals a freshly generated 32-byte passphrase
as a TPM keyed-hash object and returns a `*luks2.Token` (go-luks2's own
LUKS2 token type, with the `tpm2-*` members set by this package) to persist
in the volume's LUKS2 header. Unlike the pre-#917 sealer, `TPMSealer` drives
no TPM command of its own except the PolicyPCR trial session the SSRK path
needs (see below) — every actual seal/unseal is delegated to a
`TPMSealUnsealer` (satisfied by `*pkg/tpm2.TPM2`), the same `Seal`/`Unseal`
every other go-xkms TPM secret goes through. This closes go-xkms#917's
second finding: `pkg/luks` is no longer "a second TPM sealing implementation
beside `pkg/tpm2.(*TPM2).Seal`" — it has none.

### Configurable storage parent: `SealParent`

go-xkms#917's central decision: the TPM parent a LUKS passphrase seals under
is now an explicit config, `TPMSealerConfig{Parent SealParent, PCRBank
string}` (`pkg/luks/config.go`), not a hardcoded handle.

**`SealParentPSRK` (the default, `SealParent` zero value).** Seals under
go-xkms's own Platform SRK (PSRK), bound to go-xkms's platform PCR policy —
`pkg/tpm2`'s existing `types.TPMPolicyPlatform` mechanism. The sealed object
carries no password, so `pkg/tpm2` binds it to the platform policy's PolicyPCR
branch alone, as it does every passwordless platform-policy object. The token type is `XKMSTPMTokenType =
"xkms-tpm2"`. This is in line with go-xkms#681 (go-xkms seals only under the
PSRK, with USER PIN plus platform PCR policy authorization): the sealed
LUKS passphrase sits under the one storage parent every other go-xkms secret
sits under, and unattended boot-time unlock goes through go-xkms's own
auto-unseal path (go-xkms#677), not systemd-cryptsetup. `TPMSealer` sets no
password on the sealed child object; the platform PCR policy alone gates
unattended unseal, exactly as the barrier's own TPM2 auto-unseal strategy
does.

**`SealParentSSRK`.** Seals under the TCG-standard Shared SRK (handle
`0x81000001`) with empty parent auth, matching the pre-#917 behavior but now
as an explicit, documented, opt-in choice rather than the only option. The
sealed object's policy is a **plain PolicyPCR digest** over the caller's PCR
selection — not go-xkms's platform policy, which systemd-cryptsetup cannot
build a session for — computed by `computePCRPolicyDigest`
(`pkg/luks/tpm.go`) via a trial `PolicySession` + `PolicyPCR`, the one piece
of TPM session code this package still owns (it is PCR-digest arithmetic,
not sealing: the actual `TPM2_Create` is still `pkg/tpm2.TPM2.Seal`, given
the digest as `types.SealOptions.AuthPolicy`). The token type is
`TPMTokenType = "systemd-tpm2"`, matching `systemd-cryptsetup`'s own token so
`systemd-cryptenroll`/crypttab can unlock the volume at boot without
go-xkms running at all. This is the documented, narrow exception to
go-xkms#681 the pre-#917 code took without recording it.

**`TPMSealer.UnsealPassphrase` refuses an SSRK token.** `SealPassphrase`
works for both parents; `UnsealPassphrase` dispatches on the *sealer's own
configured parent* (not the token's `Type` field) and returns
`ErrTPMSSRKUnsealUnsupported` for `SealParentSSRK` without touching the TPM.
This is not a missing feature: `pkg/tpm2`'s `Unseal` only knows how to build
a policy session for its platform policy or a named/authorized policy
(`pkg/tpm2/authorized_policy_session.go`) — neither is a plain, caller-chosen
PolicyPCR digest, so there is no existing, reusable session-construction
path for it. Building one would be exactly the "parallel sealer"
go-xkms#917 says not to add. `systemd-cryptsetup` builds that PolicyPCR
session itself at boot; go-xkms was never going to be the one unsealing an
SSRK-parented token.

### No empty-auth bypass

Both seal paths leave the sealed object without a password and rely on
`pkg/tpm2`'s object rules (`docs/tpm2/engineering.md` §"Object
authorization"): every sealed object with an `authPolicy` — the platform
policy's PolicyPCR branch for `SealParentPSRK`, the caller's PolicyPCR
digest (`types.SealOptions.AuthPolicy`) for `SealParentSSRK` — is created
with `ObjectAttributes.UserWithAuth` clear. Its USER role then answers only a
policy session reaching that `authPolicy`; a plain empty-password
`TPM2_Unseal` is refused with `TPM_RC_AUTH_UNAVAILABLE`. An earlier version
of this package closed the bypass itself with a random, discarded guard
password on the sealed object; with the attribute cleared at the source the
guard was redundant and was removed.
`TestTPMSealer_SSRK_SealedObjectEnforcesPCRPolicy`
(`pkg/luks/tpm_simulator_test.go`) proves both halves on the simulator: the
empty-password `TPM2_Unseal` is refused, and the PolicyPCR session
systemd-cryptsetup builds from the token's PCR list unseals the passphrase.

### Token format

`*luks2.Token` (`github.com/jeremyhahn/go-luks2/pkg/luks2`) is go-luks2's
own LUKS2 token type. It models only `Type` and `Keyslots`; every other
member is carried as raw JSON in `Members`. This package writes and reads the
members `tpm2-blob`, `tpm2-pcr-bank`, `tpm2-pcrs`, `tpm2-key-handle` and
`tpm2-policy-hash`, which are `systemd-cryptenroll`'s names. `tpm2-blob` packs the sealed object's public
and private areas as `base64(uint32BE(len(public)) | public | private)`
(`EncodeTPMSealBlobs`/`DecodeTPMSealBlobs`, unchanged wire format from the
pre-#917 sealer). Persisting the token into a volume's LUKS2 header (via
`luks2.Volume.AddToken`) and adding the corresponding keyslot (via
`luks2.Volume.AddKeyslot`) is the caller's responsibility — `TPMSealer` only seals
and unseals; it does not touch a LUKS2 header.

### Passphrase handling

`TPMSealResult.Passphrase` is a `*secure.Buffer` (`sdk/go/secure` → go-qrdb's
`secure` package, per the SDK-boundary rule), not a plain `[]byte` — the
caller MUST call `Passphrase.Destroy()` once the passphrase has been
persisted (e.g. handed to `luks2.Volume.AddKeyslot`) or otherwise consumed.

## Fail-closed behavior (verified)

- `NewManager` returns `ErrNilExecutor` for a nil executor and propagates
  `VolumeConfig.Validate()` errors before constructing anything.
- `Manager.Create`/`Unlock` refuse an empty passphrase or non-positive size
  before the executor is ever called.
- Every executor error is wrapped as `&errs.Joined{Lead: ErrOperationFailed,
  Cause: err}` — a caller can `errors.Is(err, ErrOperationFailed)` without
  losing the underlying cause.
- `LibExecutor.Create` refuses with `ErrVolumeAlreadyExists` before touching
  the container file, and `LibExecutor.Unlock` refuses with
  `ErrVolumeNotFound` before attaching a loop device.
- `NewTPMSealer(nil, _)` returns `ErrTPMNoTransport` rather than
  constructing a sealer that would fail later; an invalid `SealParent` or
  `PCRBank` is refused at construction (`SealParentInvalidError`,
  `ErrInvalidPCRBank`), not at the first seal.
- A PCR-policy mismatch, a load failure, or a malformed token all return a
  typed error (`ErrTPMUnsealFailed`, `ErrTPMInvalidToken`). A panic raised
  below the unseal is recovered and returned as `ErrTPMUnsealFailed` — there is no
  code path in `UnsealPassphrase` that returns a zero-value or best-effort
  passphrase on failure.

## Neighboring packages named luks (out of scope here)

- **`pkg/storage/luks`** (root module) — a `storage.Backend` that wraps a
  `VolumeOperator` interface and fails closed (`ErrVolumeLocked`) until a
  volume is unlocked. It does **not** import `pkg/luks` — its
  `VolumeOperator` interface exists specifically to prevent an import cycle
  between the root module and `xkey`, whose `luks.Volume` satisfies this
  contract. This is the fail-closed storage gate described in detail in
  [`go-xkey/docs/luks/architecture.md`](https://github.com/automate-the-things/go-xkey/blob/main/docs/luks/architecture.md)
  §"The gate: `pkg/storage/luks.Backend`" — read that document for its
  design, not this one.
- **`go-xkey/pkg/luks`** — xKey's desktop/CLI-facing LUKS glue
  (`xkey luks2 create|unseal|lock|migrate|wipe`,
  `pkg/gui/services.StorageService`). As of go-xkms#917 it no longer drives
  `go-luks2` itself: `xkey.Volume` is a thin wrapper around `sdk/go/luks`'s
  `Executor` (`sdkluks.NewLibExecutor()`), and only the genuinely
  xkey-specific behavior remains local — privilege-drop chown after mount
  (`resolveCallingUser`/`chownTreeToCallingUser`, driven by `SUDO_UID`/
  `PKEXEC_UID`) and secure container wipe (`Wipe`, DoD/NIST pattern
  sequences). Documented in full in
  [`go-xkey/docs/luks/`](https://github.com/automate-the-things/go-xkey/tree/main/docs/luks).

## Consumers

`sdk/go/luks/luks.go` is the only importer of `pkg/luks` in this repository
outside its tests, by design — its own package comment states the intent: downstream consumers
reach LUKS + TPM sealing through this package instead of importing
`go-xkms/pkg/luks` directly. As of go-xkms#917, `go-xkey/pkg/luks` is the first
in-tree consumer of that re-export (previously `pkg/luks` had no in-tree
caller at all). Consumers outside this repository (go-quicbaas SDK shims,
go-trusted-platform's LUKS backend) are out of scope here under the
cross-project boundary.
