# Cryptographic agility — API

> **Status: NORMATIVE** · Feature: `crypto-agility` · Repo: `go-xkms` · Last verified: 2026-12-23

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

REST decodes the body strictly: an unknown field, or data after the object, is
refused with 400. A misspelled allow-list is therefore never dropped, which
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
`key-service-wrap`.

## Errors

| Condition | Class |
|---|---|
| The server has no crypto policy store | unavailable |
| Empty request, unknown scope or invalid policy | invalid argument |
| `revision` is not the stored one | failed precondition |
| Another tenant is named, or a tenant writes the operator policy | not found |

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
| Identifiers | `Name`, `Kind`, `Identifier`, `ParseName`, `Lookup`, `Identifiers`, `Strength` |
| Classes, suites and hybrids | `Class`, `ParseClass`, `ClassOf`, `Suite`, `ParseSuite`, `Hybrid`, `ParseHybrid` |
| Wire registries | `Registry`, `RegistryEntry`, `RegistryEntries`, `ToRegistry`, `FromRegistry` |
| Uses and choice | `Use`, `Uses`, `ParseUse`, `ListsUse`, `Set`, `NewSet`, `DefaultSource`, `Allowed`, `Choose`, `Negotiate` |
| Policy | `Policy`, `UsePolicy`, `Retirement`, `Key`, `Permit`, `PermitVerify` |
