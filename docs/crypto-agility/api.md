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
`key-service-wrap`, `channel-key-exchange`, `seed-signature`,
`device-policy-statement`, `reference-value`, `key-service-signature`,
`dpop-proof`, `access-token-signature`, `id-token-signature`,
`image-signature`, `provenance-signature`, `package-signature`,
`ipsec-key-exchange`, `ipsec-authentication`.

`ipsec-key-exchange` takes the name of an elliptic curve, of an ML-KEM
parameter set, or `P-384+ML-KEM-768`, the hybrid that runs both; any other name
makes the policy invalid.

**`channel-key-exchange` is stored but not enforced yet.** A policy for it is
checked and kept like any other, but no TLS or QUIC handshake reads it: server
and clients select key-exchange groups as they do without a policy. A peer that
offers only classical groups still connects when the policy requires the
`hybrid` class.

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

A `channel-key-exchange` policy does not change a handshake yet; see
[the policy document](#the-policy-document).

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
are not limited. A server without the split refuses to write a policy that names
the new uses, and refuses the key operations while such a policy is stored. The
two versions therefore cannot serve side by side, and the move is made offline:

1. Read the operator policy and the policy of every tenant, and keep those that
   list `signed-document`. With none, only steps 2, 3 and 6 apply.
2. Stop all key traffic to the cluster: signing, verifying, creating and
   rotating keys, setting device-share policies, and signing and verifying
   reference values.
3. Stop every replica, upgrade it and start it again. No replica of the old
   version may be left running.
4. Write each policy kept in step 1 again, the operator policy first. Copy its
   `signed-document` rule to `key-service-signature`, `device-policy-statement`
   and `reference-value`. Keep the `signed-document` rule itself for the
   documents it still covers.
5. Read every policy back and check that it lists the new uses. Then wait 30
   seconds, so that no replica still holds a policy it read before the writes.
6. Let key traffic in again.

Traffic let in before step 5 is complete is not held to the old restriction. To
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
