# Audit Log — User Guide

> **Status: NORMATIVE** · Feature: `audit-log` · Repo: `go-xkms` · Last verified: 2026-12-27

## What gets recorded

Every refused operation and every security-relevant success is written through
`pkg/audit` to go-qrdb's audit logger: the node's own trail, or a local file
logger when no node is embedded. Never put key material, PINs, passphrases, share
bytes or tokens in an event's `Details`.

On a server with an embedded node, set `auth.audit.enabled: true` and
`auth.audit.path` to write the trail to a hash-chained file. Without both, the
node keeps the latest 1024 events in memory.

Two trails are separate from this one:

- The ACME server's trail, configured under `acme.audit`
  ([engineering.md](engineering.md#acme-audit-trail)).
- The key-use trail of `xkmsctl` when it works on a local key directory. It is
  the file `key-use-audit.log` in the directory `<key dir>.key-use-audit`, beside
  the key directory.

## Reading it

Reading the trail back is go-qrdb's `AuditService` (`audit:read`, confined to
the caller's own tenant). xkms does not re-expose it; see
[architecture.md](architecture.md) for the sink and
[engineering.md](engineering.md) for the write-failure policy.
