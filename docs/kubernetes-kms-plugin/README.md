# Kubernetes KMS plugin

> **Status: NORMATIVE** · Scope: go-xkms · Last verified: 2026-12-10
> Conflicts with this document are defects. Fix them here first.

## Scope

A tenant's Kubernetes API server encrypts its stored data with data keys that this plugin encrypts and decrypts under a tenant key held in go-xkms. The plugin serves the Kubernetes KMS v2 interface over a Unix socket, reports the key identifier, and keeps data written before a rotation readable after it. It protects data at rest only: a cluster administrator can still read Kubernetes Secret objects through the API. It is a separate binary or adapter compiled only under the shared build tag `kubernetes`, off by default; no go-xkms daemon links Kubernetes libraries.

## Acceptance

Behind the `kubernetes` build tag, a separate binary. It serves the Kubernetes KMS v2 gRPC service on a Unix socket: `Encrypt` seals the API server's data-key seed with the cluster's tenant key through `sdk/go` and returns one ciphertext (nonce, tag and sealed bytes) with `key_id` `<key>/<version>`; `Decrypt` opens it under the version in `key_id`; `Status` returns health and the current `key_id`, which equals the `key_id` `Encrypt` returns and changes on rotation. Algorithms are negotiated per the cryptographic agility contract ([crypto-agility/engineering.md](../crypto-agility/engineering.md)); default: `AES-256-GCM`, and `key_id` changes when the algorithm does. The ciphertext and the `key_id` each stay under 1 kB; annotation keys are fully qualified domain names, annotations stay under 32 kB in total, and nothing secret goes in them because the API server stores them in the clear. The plugin is called for the seed at start, on rotation and on a decrypt the API server has not cached, so an API server is not ready until the plugin answers. Secrets written before a rotation still decrypt. The caller's tenant comes from its identity (`kms-caller-identity`, shipped). Acceptance: an unmodified API server with this plugin as its only provider stores, reads and, after a key rotation, re-reads a Secret.

## Documents

- [user.md](user.md): build, configure and run `xkms-kubernetes-kms`, the API server's encryption configuration, rotation, moving to another key and retiring an old one.

## Tests

The acceptance test `TestKMSPlugin_APIServerAcceptance` (`test/integration/kubernetes/kms_test.go`, `make integration-test-kubernetes`) runs the plugin binary against xkmsd over mutual TLS as the only provider of a stock API server of each supported minor: a Secret is stored with no clear text in etcd, reads after an API server restart, a key rotation and a move to a second key, new Secrets carry the new `key_id`, and with the plugin stopped the API server does not become ready.

## Annotations

The plugin sends no annotations, so the annotation limits above are met with nothing stored in the clear. A decrypt request that carries any is refused (`ErrAnnotations`).
