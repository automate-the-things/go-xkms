# Attested caller gate

> **Status: NORMATIVE** · Feature: `attested-caller-gate` · Repo: `go-xkms` · Last verified: 2026-12-27

The gate refuses chosen permissions to a caller that has not proved the state
of its machine with a TPM quote. It runs after authentication and after RBAC,
and it only narrows what RBAC allows. It does not admit a node to a cluster.

Code: `pkg/attestation/peergate`; wiring in `pkg/server/peer_gate.go` and
`pkg/apimodule`. SPEC row: [attested-caller-gate](../SPEC.md).

## Turning it on

`attestation.peer_gate` in the xkmsd configuration:

| Value | Effect |
|---|---|
| `off` (default, also when empty) | No gate |
| `optional` | The gate checks the caller's current evidence record. A caller with no record is admitted; a caller whose record does not pass is refused. Use `required` to enforce proof |
| `required` | Every caller needs evidence that passes |

Any other value is a `*ModeError`. The gate works only with `datastore.mode`
`standalone`.

go-xkms ships no reference values, so the policy comes from the program that
embeds it:

- **An embedded xkmsd** passes `server.WithAttestedCallerPolicy(policy)`. The
  mode comes from the configuration, not from the policy. A configured gate
  with no policy stops startup with `ErrAttestedCallerPolicyMissing`, so the
  stock `xkmsd` binary cannot run with the gate on.
- **A module host** passes `apimodule.WithAttestedCallerGate(policy)`
  (re-exported by `sdk/go`) together with `WithQRDBClient`, and gives
  `Module.PeerAttestationGate()` to go-qrdb's `node.WithPeerAttestationGate`.

`GatePolicy` fields:

| Field | Meaning |
|---|---|
| `Mode` | The mode for a module host; empty means `required` |
| `Quote` | The policy the quote is judged by, PCR values included |
| `DeviceIdentity` | Optional: also require a DevID certificate. Its roots are the `idevid-issuer` roots of the trust-root store, read live. When its own `Anchors` is set as well, the certificate must chain to both |
| `Permissions` | The permissions the gate covers. Required |
| `MaxEvidenceAge` | How old accepted evidence may be. Required, above zero |

`peer_attestation:challenge` and `peer_attestation:submit` cannot be gated: a
caller needs them to pass the gate.

## Protocol

The caller must use mutual TLS. It is named by the SHA-256 thumbprint of its
verified client certificate's public key.

1. **Challenge** returns a 32-byte nonce. It lives one minute by default, is
   used once, and a caller has one outstanding at a time.
2. **Submit** sends the quote over that nonce, bound to the TLS session by its
   exporter value. The server stamps the receipt time.
3. Each request for a gated permission judges the stored quote again under
   the current policy.

| Transport | Challenge | Submit |
|---|---|---|
| REST | `POST /api/v1/peer-attestation/challenge` | `POST /api/v1/peer-attestation/evidence` |
| gRPC | `PeerAttestationChallenge` | `SubmitPeerAttestation` |
| MCP | `peer.attestation.challenge` | `peer.attestation.submit` |

## Evidence store and failure

Evidence is kept in the go-qrdb database `peergate`, for at most 100,000
callers by default. A record older than 24 hours may be evicted when the store
is full, never while it has room. Until the datastore is bound the gate refuses: it fails
closed. Typed errors: `ConfigError`, `ModeError`, `PeerCertificateError`,
`ChallengeError`, `AttestedPeerError`, `CapacityError`, `StoreError`,
`QuoteError` and `NonceError`.

## Seams

The gate consumes go-qrdb's peer-attestation hook and provides one option to
the program that embeds go-xkms. go-quicbaas embeds it, supplies the PCR policy
from its reference-values store, and passes the gate on to
go-trusted-platform, whose proxy, VPN and admission checks build on it.

Planned under `identity-standing`: the gate reads the one standing record of
the device and judges by the tenant's Verifier and the reference values
assigned to that device (`reference-value-sets`), in place of the one PCR
policy its host supplies.

## Tests

`pkg/attestation/peergate/*_test.go`, `pkg/server/peer_gate_test.go`,
`pkg/server/peer_gate_anchors_test.go`,
`pkg/apimodule/module_peergate_anchors_test.go` and
`sdk/go/attestation_peergate_test.go`.
