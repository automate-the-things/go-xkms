# Trust-root list sync

> **Status: NORMATIVE** · Feature: `trust-root-list-sync` · Repo: `go-xkms` · Last verified: 2026-12-23

Replaces all trust roots of one purpose from a signed list, in one step. The
store records which list it holds and refuses an older one. SPEC row:
[trust-root-list-sync](../SPEC.md). How roots are stored and used:
[trust-roots](../trust-roots/architecture.md).

This is a Go API in `pkg/attestation/truststore`. No REST, gRPC, QUIC or MCP
method, CLI command or daemon setting calls it. `sdk/go/truststore` re-exports
`DAOStore`, but not the `RootListAuthority` type the method takes.

```go
func (s *DAOStore) ApplyRootList(ctx context.Context, authority RootListAuthority, signed []byte) (RootListPosition, error)
```

`RootListAuthority` names the purpose and the certificate whose key must sign
its lists. It can also carry the operator's and the tenant's crypto policy, which
the signature must then satisfy.

## List format

A DSSE envelope with payload type
`application/vnd.xkms.trust-root-list+json`. The signature's `keyid` is the
SHA-256 fingerprint of the authority certificate.

| Payload field | Meaning |
|---|---|
| `purpose` | The purpose whose roots the list replaces |
| `sequence` | The list number, starting at 1 |
| `issued_at` | When the authority issued it |
| `roots` | The root certificates in DER, at most 1024 |
| `signatureAlgorithm` | The algorithm the list is signed with; may be absent |

The authority key is ECDSA on P-256, P-384 or P-521, Ed25519, or RSA. A list that
names no algorithm is checked with SHA-256, SHA-384 or SHA-512 for the three
curves, and with RSA-PSS over SHA-256 for RSA.

## Rules

| Case | Result |
|---|---|
| Signed by the authority, sequence above the one held | The purpose's roots are replaced and the position recorded in one compare-and-swap |
| No signature | `ErrRootListUnsigned` |
| Another signer, another purpose, or an algorithm the policies refuse | `ErrRootListAuthority` |
| Sequence equal to or below the one held | `ErrRootListStale` |
| Does not parse | `ErrRootListInvalid` |

- The first list for a purpose also withdraws the roots that were added to it
  one by one.
- A root that came from a list cannot be removed or reclassified by hand.
- `RootListPositions` reports the purpose, authority, sequence and digest of
  each list held. An appraisal result carries the positions it was judged by
  in `trust_root_lists`.

## Tests

`pkg/attestation/truststore/rootlist*_test.go`,
`pkg/attestation/appraisal/verifier_root_list_*_test.go` and
`pkg/server/attestation_trust_root_list_test.go`.
