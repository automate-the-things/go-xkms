# Kubernetes KMS plugin

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant's Kubernetes API server encrypts its stored data with data keys that this plugin encrypts and decrypts under a tenant key held in go-xkms. The plugin serves the Kubernetes KMS v2 interface over a Unix socket, reports the key identifier, and keeps data written before a rotation readable after it. It protects data at rest only: a cluster administrator can still read Kubernetes Secret objects through the API. It is a separate binary or adapter compiled only under the shared build tag `kubernetes`, off by default; no go-xkms daemon links Kubernetes libraries.

## Acceptance

A Kubernetes KMS v2 plugin over a Unix socket encrypts and decrypts API-server data keys with a tenant key held in go-xkms, reports the key identifier, and reads back secrets written before and after a key rotation. Compiled only under the shared build tag `kubernetes`, off by default in go-xkms.
