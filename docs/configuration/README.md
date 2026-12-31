# Configuration Documentation

> **Status: REFERENCE** · Last verified: 2026-12-27
> Index of configuration topics; each feature folder is normative for its own keys.

This directory contains configuration guides for various aspects of go-xkms.

## Configuration Topics

### Daemon Configuration
- [xkmsd configuration](../xkmsd-configuration/user.md) - Where a setting comes from, environment names, reload, settings xkmsd insists on
- [`xkmsd init`](../init-ceremony/cli.md) - Flags and variables of the first bootstrap

### Build Configuration
- [Build toggles](../crypto-backends/engineering.md#build-toggles) - Build tags and the `WITH_*` Makefile toggles

### Encryption Configuration
- [Symmetric Encryption & AEAD](../symmetric-aead/) - Algorithm auto-selection, per-key byte budgets and symmetric key usage

### Bootstrap Configuration
- [CA Bundle Bootstrap](../trust-bootstrap/engineering.md#configuration) - Noise bootstrap listener and the resolver's `trust:` section

### Barrier and PIN Configuration

The barrier encrypts the node's data plane at rest; the PIN manager governs
the user PIN. Both are top-level sections of the `xkmsd` configuration
(`pkg/config/config.go:58-59`).

#### Barrier Configuration

Keys of `BarrierConfig` (`pkg/config/config.go:164`):

```yaml
barrier:
  # Required: with the barrier off, ComplianceGaps reports it and the daemon
  # refuses to start.
  enabled: true

  # none | passphrase | shamir | tpm2 | pkcs11 | awskms | gcpkms | azurekv | vault
  # Empty defaults to passphrase. passphrase and shamir never auto-unseal:
  # the secret is supplied at initialize/unseal time, never in configuration.
  strategy: tpm2

  # Barrier root-key location in the seal store.
  root_key_path: ""

  # M-of-N quorum for the shamir strategy.
  shamir_threshold: 0
  shamir_total: 0

  # Parsed, but read by nothing: strategy alone selects the seal.
  preference_order: [tpm2, pkcs11]

  # Let the pre-unseal listener bind a non-loopback server.host (default false).
  sealed_window_allow_remote: false

  # How long the pre-unseal listener waits; empty = 15 minutes,
  # "0"/"none"/"disabled" = wait indefinitely, otherwise a Go duration.
  sealed_window_timeout: "10m"
```

#### PIN Configuration

Keys of `PINConfig` (`pkg/config/config.go:265`):

```yaml
pin:
  enabled: true
  # "" or auto | software | tpm2 (pkg/server/pin_manager.go:32)
  strategy: auto
  max_attempts: 5
  lockout_duration: 5m
```

PIN state is stored under `<datastore.path>/pin`, so `datastore.path` must be
set when the PIN manager is enabled (`pkg/server/pin_manager.go:61-68`).
`max_attempts` and `lockout_duration` are parsed but not read by the server.

**Related documentation:**
- [Sealing and Barrier](../sealing-and-barrier/architecture.md)
- [PIN Management](../pin-management/architecture.md)
- [CLI PIN Commands](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/cli/pin.md)

### Attested-Caller Gate

`attestation.peer_gate` (`pkg/config/attestation.go:66`) installs go-qrdb's
attested-caller gate on the embedded node:

```yaml
attestation:
  # off (default) | optional | required. optional admits a peer that has
  # never submitted evidence and refuses one whose evidence fails; required
  # refuses any gated call without fresh, passing evidence.
  peer_gate: required
```

Any value but `off` requires `datastore.mode: standalone`, and an unknown value
fails validation (`pkg/config/config.go:1914-1920`). The policy (anchors, PCR
baseline, gated permissions, maximum evidence age) is not configuration: the
embedder passes it with `server.WithAttestedCallerPolicy`. See
[Attested Peer](../attested-peer/api.md#installing-the-gate).

### GCP Cloud KMS: ML-DSA

`backends.gcpkms.mldsa_probe_keys` names one existing key per ML-DSA parameter
set the backend is to offer, each by the full resource name of a key version in
the configured `location`:

```yaml
backends:
  gcpkms:
    enabled: true
    project_id: my-project
    location: us-east1
    key_ring: xkms
    mldsa_probe_keys:
      - projects/my-project/locations/us-east1/keyRings/probe/cryptoKeys/ml-dsa-65/cryptoKeyVersions/1
```

- The algorithm of a key is `PQ_SIGN_ML_DSA_44`, `PQ_SIGN_ML_DSA_65` or
  `PQ_SIGN_ML_DSA_87`. Use keys of the configured project: the backend creates
  its own keys there.
- `xkmsd` signs with each key when it starts, verifies the signature, and offers
  the parameter sets of these keys. It creates no key for this.
- A key that cannot be read, is no ML-DSA key or whose signature does not verify
  stops the start with an error that names the key.
- With no key named, the backend offers no post-quantum parameter set.
- An ML-DSA key already in Cloud KMS signs only when a key of its parameter set
  is named here. Otherwise signing with it is refused as not supported, and no
  signing request is sent to Cloud KMS, though the key's metadata may be read to
  find the version that signs. Its public key can still be read and its
  signatures verified.
- A key listing shows the parameter set of the version that signs, not that of
  the key's version template. It shows none when that version's public key cannot
  be read; the key itself stays in the listing.
- Rotation gives the new version the algorithm of the key's version template. A
  template of an ML-DSA parameter set with no key named here is refused as not
  supported, and no version is created. So is an `_EXTERNAL_MU` template of any
  set: the backend sends the message, not its representative. A template that
  cannot be read or names no algorithm stops the rotation too. Every rotation of
  an asymmetric key therefore needs `cloudkms.cryptoKeys.get`.
- When the template changes during a rotation, Cloud KMS can still create a
  version the backend cannot sign with. The rotation then fails with an error
  that names the version. Disable or destroy that version.
- `xkmsd` signs with the newest enabled version it can sign with, also after a
  restart. When a key has no such version, the newest enabled one is selected
  and signing with it is refused.
- Cloud KMS signs an ML-DSA message of at most 64 KiB; the backend refuses a
  longer one.

### Backend-Specific Configuration

`backends.awskms.mldsa_probe_keys` (`AWSKMSConfig`,
`pkg/config/config.go:1275`) lets the AWS KMS backend use ML-DSA:

```yaml
backends:
  awskms:
    # One existing key for each ML-DSA parameter set to be used, each a key ID,
    # a key ARN or an alias. Empty (default): the backend offers no ML-DSA.
    mldsa_probe_keys:
      - alias/xkms-mldsa-65
```

At start xkmsd signs with each key and verifies the signature, and the backend
then offers the parameter sets of these keys. It creates no key to find out. A
key that cannot be read, is no ML-DSA key or fails the round trip stops the
start. The credentials need `kms:GetPublicKey` and `kms:Sign` on each key. AWS
KMS signs ML-DSA messages of at most 4096 bytes; a longer one is refused.

The setting also decides over ML-DSA keys that already exist. When no probe key
of a parameter set is named any more, the backend refuses to sign, verify or
adopt with the keys of that set after the next start. The keys stay in AWS KMS
and work again once a probe key of their set is named. A request that names
another parameter set than the key has is refused.

- [TPM2 Session Encryption](../tpm2/engineering.md#bus-protection) - TPM 2.0 session encryption (always on, not configurable)

### TPM Dashboard GUI

The xkey GUI's TPM view (`go-xkey/frontend/src/views/TPM.svelte`) is documented
in [xkey GUI](https://github.com/automate-the-things/go-xkey/blob/main/docs/gui/user.md); policy management is in
[TPM policies](../tpm-policies/user.md).

## Configuration Best Practices

1. **Security**: Always use hardware-backed storage for production environments
2. **Key Types**: Choose appropriate key types and algorithms for your use case
3. **Storage**: Configure appropriate storage backends for your deployment model

## See Also

- [Architecture Overview](../architecture/architecture.md)
- [Backend Documentation](../crypto-backends/)
- [Getting Started Guide](https://github.com/automate-the-things/go-xkey/blob/main/docs/usage/getting-started.md)
