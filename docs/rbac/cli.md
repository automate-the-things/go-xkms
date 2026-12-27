# RBAC — CLI

> **Status: NORMATIVE** · Feature: `rbac` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. There is no `xkmsctl role` command group — verified
absent from `cmd/xkmsctl/`. Role **assignment** happens as one flag on user
registration; role **definition** (custom roles) has no CLI surface at all
(see engineering.md's SDK-only note). This page covers the `--role` flag
and the [`user` and `admin` verbs](#the-user-and-admin-verbs).

## `xkmsctl user register` — the `--role` flag

| Flag | Type | Default | Purpose |
|---|---|---|---|
| `--role` | string | `""` (resolves to `user`) | a built-in role (`so`, `admin`, `operator`, `user`, `auditor`) or a custom role the tenant holds; the server refuses a role the tenant does not hold |

```
xkmsctl user register alice --email alice@example.com --role operator
```

**The first user ever registered always receives `admin`**, regardless of
what `--role` is passed. Every subsequent registration honors `--role`,
defaulting to `user` when omitted.

The command sends any role name to the server, which refuses one the tenant
does not hold.

## `xkmsctl admin` — always `admin`

Every admin-enrollment verb under `xkmsctl admin` (`cmd/xkmsctl/admin.go`)
assigns the `admin` role unconditionally; there is no `--role` flag to
override it, because an administrator is by definition the `admin` role.

## The `user` and `admin` verbs

Both groups accept `--storage-path` (default `$XKMS_STORAGE_PATH`, then
`/var/lib/xkms`). `list`, `get <username>`, `delete <username>`,
`disable <username>`, `enable <username>` and `status` exist in both and take no
other flags.

| Verb | Flags | Purpose |
|---|---|---|
| `user register <username>` | `--email` (**required**), `--display-name`, `--role` | Create a pending account and print its one-time invitation |
| `user invite redeem <link-or-token>` | `--tenant-id` (required with a bare token), `--method` (`fido2`, the default, or `piv`), `--piv-cert-file` (for `piv`), `--device`, `--user-verification`, `--timeout` (`30s`), `--origin`, `--pin-stdin`, `--pin` | Enroll the first credential and activate the account |
| `user login <email>` | `--tenant` (empty: the system tenant), `--device`, `--user-verification`, `--timeout` (`30s`), `--origin`, `--pin-stdin`, `--pin` | Sign in with a FIDO2 key and print a token |
| `user credentials <username>` | | List the user's FIDO2 credentials |
| `user update <username>` | exactly one of `--enable`, `--disable` | Enable or disable the account |
| `user bind-cert <username>` | `--cert-file`, or `--thumbprint` with an optional `--not-after` (Unix seconds) | Bind an mTLS client certificate to the user |
| `admin create <username>` | `--method` (`fido2`, the default, or `mtls`), `--email` (required for `fido2`), `--display-name`, `--cert-file` (for `mtls`) | Create an administrator |

With `--method fido2`, `admin create` prints an invitation that the
administrator redeems with `user invite redeem`; with `--method mtls` the
account is active at once.

An authenticator PIN is read from `--pin-stdin`, then `XKMS_FIDO2_PIN`, then
`--pin`. Prefer `--pin-stdin`: `--pin` is visible in the process list.

```
TOKEN=$(printf '%s' "$PIN" | xkmsctl --server https://kms.example.com:8443 -o json \
  user login admin@example.com --pin-stdin | jq -r .token)
xkmsctl --server https://kms.example.com:8443 --token "$TOKEN" \
  user bind-cert alice --cert-file alice.pem
```

The text output of `user login` holds more than the token, so take it from the
JSON output. `xkmsctl` reads the token from `--token` only, not from an
environment variable.

## No role-reassignment verb

`xkmsctl user update <username>` exists, but only toggles
`--enable`/`--disable`. There is no command to change an existing user's
role. To change a user's effective permissions, either use the SDK's
`xkms.Auth(qrdbClient)` accessors directly (engineering.md), or delete and
re-register the user with the desired `--role`.

## Enabling RBAC itself

RBAC is a server configuration, not a CLI flag — there is no `xkmsctl
config set auth.enable_rbac=true` equivalent. Set `auth.enable_rbac: true`
in `xkmsd`'s own configuration; see
[`../xkmsd-configuration/cli.md`](../xkmsd-configuration/cli.md) for how
`xkmsd` resolves configuration, and engineering.md's Configuration section
for the exact keys.
