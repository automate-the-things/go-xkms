# Cryptographic agility — API

> **Status: NORMATIVE** · Feature: `crypto-agility` · Repo: `go-xkms` · Last verified: 2026-12-27

Two operations read and replace a crypto policy. What a policy means is
[`engineering.md`](engineering.md#4-policy).

| Operation | REST and QUIC | gRPC and Unix | MCP | Go SDK | Permission |
|---|---|---|---|---|---|
| Read | `GET /api/v1/crypto-policy?scope=&tenant=` | `CryptoPolicyGet` | `crypto.policy.get` | `CryptoPolicyGet` | `crypto_policy:get` |
| Replace | `PUT /api/v1/crypto-policy` | `CryptoPolicySet` | `crypto.policy.set` | `CryptoPolicySet` | `crypto_policy:update` |

`scope` is `operator` or `tenant`. Any caller with `crypto_policy:get` reads
the operator policy; only a system-tenant identity writes it. `tenant` is
optional and names the caller's own tenant; any other is refused.

The TypeScript SDK has no crypto-policy client.

## Requests and responses

The body of the `PUT`:

| Field | Type | Meaning |
|---|---|---|
| `scope` | string | `operator` or `tenant` |
| `tenant` | string | optional; the caller's own tenant |
| `revision` | uint64 | the revision the write replaces; `0` when none is stored |
| `policy` | object | the new policy document |

REST, QUIC and MCP decode the request strictly: an unknown field, or data after
the object, is refused (REST and QUIC answer 400, MCP invalid params). A misspelled allow-list is therefore never dropped, which
would allow every supported name.

Both operations return `scope`, `tenant` (empty for the operator policy),
`revision` and `policy`. Revision `0` means no policy is stored and the scope
limits nothing.

### The policy document

A document is `{"uses": [...]}`. Each entry limits one use:

| Field | Type | Meaning |
|---|---|---|
| `use` | string | a use name from the list below |
| `allowed` | string array | the names allowed; empty means every supported name |
| `min_strength` | int | minimum security strength in bits; `0` means none |
| `min_rsa_modulus` | int | minimum RSA modulus in bits; `0` means none |
| `min_hash_output` | int | minimum hash output in bits; `0` means none |
| `required_class` | string | `classical`, `post-quantum` or `hybrid`; empty means any |
| `retired` | array | names out of new use: `name`, and an optional `verify_until` time until which old signatures still verify |

The three minimums range from 0 to 65536; a value outside that is refused.

Use names: `key-release-wrap`, `evidence-binding-digest`,
`measurement-log-digest`, `image-layer-key-wrap`, `state-data-key`,
`image-layer-cipher`, `signed-document`, `unit-certificate-key`,
`unit-certificate-curve`, `certificate-issuer-signature`,
`service-account-token`, `transparency-log-signature`, `luks2-cipher`,
`luks2-key-size`, `luks2-kdf`, `luks2-integrity`, `stored-secret`,
`key-service-wrap`, `seed-signature`, `device-policy-statement`,
`reference-value`, `key-service-signature`, `dpop-proof`,
`access-token-signature`, `id-token-signature`, `image-signature`,
`provenance-signature`, `package-signature`, `ipsec-key-exchange`,
`ipsec-authentication`.

`ipsec-key-exchange` takes the name of an elliptic curve, of an ML-KEM
parameter set, or `P-384+ML-KEM-768`, the hybrid that runs both; any other name
makes the policy invalid.

## Errors

| Condition | Class |
|---|---|
| The server has no crypto policy store, or could not open it | unavailable |
| Empty request, unknown scope or invalid policy | invalid argument |
| `revision` is not the stored one | failed precondition |
| Another tenant is named, or a tenant writes the operator policy | not found |

A policy is invalid when it lists a use twice, names an unknown use, class or
algorithm, sets a minimum out of range, or is a tenant policy that allows
something the operator's does not. A write of the operator policy, or of the
system tenant's own policy, is also refused as an invalid argument when a key
the service depends on could no longer be used: the CA key, which also signs
the transparency log's heads, a tenant issuer's key, or the sealing key of a
backend. The error names the key.

## Where a policy applies

The key operations check the operator's and the tenant's policy before a key is
used:

| Operation | Use |
|---|---|
| Sign, verify, and creating or rotating a signing key | `key-service-signature` |
| Encrypt, decrypt, and creating a secret key | `stored-secret` |
| Wrap and unwrap a key | `key-service-wrap` |

Setting a device-share policy is checked under `device-policy-statement`, and
signing or verifying a reference value under `reference-value`. A policy on
`signed-document` limits none of these.

A name outside a policy is refused as an invalid argument. A retired name still verifies, decrypts and
unwraps until its `verify_until`, and is refused after it. A server keeps the
policies it read for 30 seconds. A write takes effect at once in the server
that made it, and within 30 seconds in every other server of a cluster.

The algorithm discovery response (`Algorithms`) gives an authenticated caller
the names its tenant may use and the default of each use, in `allowed`. The
field is absent when the set cannot be computed.

## Moving a `signed-document` policy to the split uses

Before the uses were split, a policy on `signed-document` also limited signing
with a key in the key service, device-share policies and reference values. A
server with the split does not read that rule for them: until the policy names
`key-service-signature`, `device-policy-statement` and `reference-value`, they
are not limited. Two kinds of server come before the split:

- **A server that does not know the new uses.** It refuses to write a policy
  that names one, and refuses the key operations while such a policy is stored.
  Its `signed-document` rule is the only one for all of these signatures.
- **A server that knows the new uses but does not apply them all.** It holds
  key-service signatures to `key-service-signature` already, and device-share
  policies and reference values still to `signed-document`. Its policies may
  hold a rule for any of the new uses, and an `ipsec-key-exchange` rule with a
  name that is not valid any more.

Neither can serve beside a server with the split, and the move is made offline:

1. On the old version, read the operator policy and the policy of every tenant.
   Keep those that list `signed-document`. With none, leave out step 5.
2. Still on the old version, check every `ipsec-key-exchange` rule, in
   `allowed` and in `retired`. The new version takes only `P-256`, `P-384`,
   `P-521`, `X25519`, `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` and
   `P-384+ML-KEM-768` there. It checks the whole stored policy before it serves
   a key operation, so one other name, such as `RSA`, makes it refuse all of
   them. Take each such name out and write the policy again, the operator policy
   first. When that would leave `allowed` empty, name the exchanges you want in
   its place: an empty list allows every name. The old version does not know
   `P-384+ML-KEM-768`; add it after the upgrade.
3. Stop all key traffic to the cluster: signing, verifying, creating and
   rotating keys, setting device-share policies, and signing and verifying
   reference values.
4. Stop every replica, upgrade it and start it again. No replica of the old
   version may be left running.
5. Write each policy kept in step 1 again, the operator policy first. Keep the
   `signed-document` rule itself for the documents it still covers, and give
   each new use one rule. A policy that lists a use twice is refused.
   - A use the policy has no rule for: copy the `signed-document` rule to
     `device-policy-statement` and `reference-value`, and to
     `key-service-signature` only when the old version did not know that use.
     When it did, a missing rule means these signatures were not limited, and a
     copy is a new restriction.
   - `key-service-signature` has a rule: leave it as it is. It is the rule the
     old version applied, and the `signed-document` rule in its place could
     allow more.
   - `device-policy-statement` or `reference-value` has a rule: the old version
     stored it and applied `signed-document`. Merge the two so that the stricter
     one stays, field by field: the names both allow (an empty `allowed` allows
     every name), the higher of each minimum, the `required_class` that is set,
     and every retired name with the earlier `verify_until` (none is the
     earliest). When no name is left, or the two classes differ, choose the
     names yourself before traffic resumes; never write an empty `allowed` for
     it.
6. Read every policy back and check that it lists the new uses once each. Then
   wait 30 seconds, so that no replica still holds a policy it read before the
   writes.
7. Let key traffic in again.

Traffic let in before step 6 is complete is not held to the old restriction. To
go back to a version without the split, stop the traffic again and take the new
uses out of every policy before the first old replica starts.

## Go SDK

`sdk/go` carries both operations on its client:

```go
cur, err := client.CryptoPolicyGet(ctx, &xkms.CryptoPolicyRequest{Scope: "tenant"})
if err != nil {
    return err
}
next, err := client.CryptoPolicySet(ctx, &xkms.CryptoPolicySetRequest{
    Scope:    "tenant",
    Revision: cur.Revision,
    Policy:   policy, // *xkms.CryptoPolicyDocument
})
```

`sdk/go/cryptoagility` works on algorithm names and policies without a server:

| Group | Names |
|---|---|
| Identifiers | `Name`, `Kind`, `Identifier`, `ParseName`, `Lookup`, `Identifiers`, `LUKS2Identifiers`, `FormatIdentifiers`, `Strength`, `HashOutput` |
| Classes, suites and hybrids | `Class`, `ParseClass`, `ClassOf`, `Suite`, `ParseSuite`, `Hybrid`, `ParseHybrid` |
| Wire registries | `Registry`, `RegistryEntry`, `RegistryEntries`, `ToRegistry`, `FromRegistry` |
| Uses and choice | `Use`, `Uses`, `ParseUse`, `ListsUse`, `Set`, `NewSet`, `DefaultSource`, `Allowed`, `Choose`, `Negotiate` |
| Policy | `Policy`, `UsePolicy`, `Retirement`, `MaxPolicyBits`, `Key`, `KeyFromPublic`, `Permit`, `PermitVerify`, `PermitAny`, `RSAModulusPermitted` |
