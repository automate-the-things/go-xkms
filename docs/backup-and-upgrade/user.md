# Backup and Upgrade — User Guide

> **Status: REFERENCE** · Feature: `backup-and-upgrade` · Repo: `go-xkms` · Last verified: 2026-12-23

## What exists today

| Task | Status |
|---|---|
| Back up a node | not available: no `xkmsctl` or `xkmsd` command, API route or `make` target does it |
| Restore a node | not available |
| Upgrade a data directory to a newer release | not available, and not guaranteed to work |
| Move data to another `datastore.engine` or `datastore.mode` | not available; see [Switching engines or modes](../datastore/user.md#switching-engines-or-modes) |

The row `node-backup-restore` of the [specification](../SPEC.md) covers
backup and restore and is not finished. Nothing covers upgrades: during alpha, no release promises
to open a data directory that another release wrote. Treat a node's data as
something you may have to create again. Do not make a node the only holder of a
key you cannot lose.

## Where a node keeps its state

If you copy files yourself, this is what a node needs. The project does not
test such a copy or a start from one.

| State | Location |
|---|---|
| Datastore: key records, users, vaults and the barrier | `datastore.path` |
| CA bundle, bootstrap TLS certificate, administrator files from `xkmsd init` | `datastore.path` |
| Seal secrets for the `pkcs11` and `vault` barriers, and for a cloud seal with `credential_source: preseal` | `<datastore.path>/preseal` |
| TPM key blobs that unseal the barrier | `<datastore.path>/tpm2-keys` |
| PIN state | `<datastore.path>/pin` |
| ACME state and its audit log | `acme.data_dir`, by default `<datastore.path>/acme` |
| Software keys | `backends.software.path`, `backends.pkcs8.path` |
| CA files | `ca.home-dir`, when set |
| Audit log | `auth.audit.path`, when set |
| Configuration | `/etc/xkms/xkmsd.yaml`, and `/etc/xkms/environment` with the systemd unit |

Three limits apply to any copy:

- **Hardware and cloud keys are not in these files.** A key in a TPM, an HSM or
  a cloud key service stays there.
- **The barrier still applies.** A copy is unreadable without the unseal
  secret. With the `tpm2` strategy, and for the files in `preseal`, only the
  same TPM in the same measured state can release the secret.
- **A running node is still writing.** Stop `xkmsd` before you copy anything.

## Installing a newer release

Until the version 1 release-candidate freeze any release may change the stored
format, with no migration code (see
[Public surfaces and compatibility](../release/compatibility.md)). `xkmsd` does
not compare the version of a data directory with its own.

A few subsystems do convert their own older records when they start: SSH
stores, WebAuthn credentials and the storage of backend PINs. They cover only
those records and are not a general upgrade.

To try a newer release, start it on a new, empty data directory and provision
it with `xkmsd init`. Keep the old directory and the old binary until you no
longer need the keys in it.

## Restart or reload

`SIGHUP` (`systemctl reload xkmsd`) applies only the `logging` and `auth`
sections. A new binary, or a change to any other section, needs a restart. After
a restart a node with a `passphrase` or `shamir` barrier stays sealed until an
operator unseals it. See
[Sealing and Barrier](../sealing-and-barrier/user.md#unsealing).
