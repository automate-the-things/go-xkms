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

`key-service-signature`, `device-policy-statement` and `reference-value` were
split from `signed-document`. A server with the split does not read a
`signed-document` rule for them: a use that no policy lists is not limited. Which
steps apply depends on the version the cluster runs now. Its algorithm discovery
response shows which one that is:

- **Before the split.** `allowed` has no entry for `key-service-signature`. The
  `signed-document` rule also limits signing with a key in the key service,
  device-share policies and reference values. This version refuses to write a
  policy that names the new uses, and refuses the key operations while such a
  policy is stored.
- **Partly split.** `allowed` has an entry for `key-service-signature`, and key
  operations are held to that rule alone. Device-share policies are still held to
  `signed-document`. A policy may already list any of the three new uses.

In both cases the old and the new version cannot serve side by side, and the
move is made offline. Follow the steps also when no policy lists
`signed-document`: step 3 concerns every policy, and only step 6 falls away.

1. **Freeze policy writes.** Take the `crypto_policy:update` permission from
   everyone except the identities that make this move, and keep it so until step
   8. From here on only the writes of these steps are made. A policy written
   after the list of step 2 was made would be missed.
2. **List and save.** Read the operator policy and the policy of every tenant,
   each tenant's with an identity of that tenant, and save each one with its
   revision. Note which list `signed-document`.
3. **Check `ipsec-key-exchange`, still on the old version.** The old version
   accepts names there that are no key exchange, such as `RSA`. The new version
   accepts only `P-256`, `P-384`, `P-521`, `X25519`, `ML-KEM-512`, `ML-KEM-768`,
   `ML-KEM-1024` and `P-384+ML-KEM-768`. One other name, in `allowed` or in
   `retired`, makes the whole policy invalid, and every key operation the policy
   covers is refused, also for uses that have nothing to do with IPsec. Correct
   each such policy before the upgrade, the operator policy first:
   - Remove the other names from `retired`. This allows nothing more.
   - Remove the other names from `allowed` when an accepted name remains there.
   - When none would remain, do not leave `allowed` empty: an empty list means
     every supported name. The old list permitted no accepted exchange. To keep
     that, put one accepted name in `allowed` and the same name in `retired`
     without a `verify_until`, for example `"allowed": ["P-384"], "retired":
     [{"name": "P-384"}]`. To permit an exchange instead, list it in `allowed`
     only.
   - A tenant's `allowed` may name only what the operator policy permits. Where
     the corrected operator rule permits no exchange, leave the use out of the
     tenant policy. The operator rule already refuses every name.

   Save each corrected policy as well, with its new revision.
4. **Stop all key traffic** to the cluster: signing, verifying, creating and
   rotating keys, setting device-share policies, and signing and verifying
   reference values.
5. **Upgrade.** Stop every replica, upgrade it and start it again. No replica of
   the old version may be left running.
6. **Write the new uses** into each policy that lists `signed-document`, the
   operator policy first. Keep the `signed-document` rule itself for the
   documents it still covers. A policy lists each use once, so never add a second
   rule for a use:
   - *Before the split:* copy the `signed-document` rule to
     `key-service-signature`, `device-policy-statement` and `reference-value`.
   - *Partly split:* leave a `key-service-signature` rule exactly as it is. It is
     the one in force, and the `signed-document` rule may allow more. Where there
     is none, key operations were not limited, and adding one is a new
     restriction, not part of the move. Copy the `signed-document` rule to
     `device-policy-statement` when the policy has no rule for it, and otherwise
     combine the two as described below. Copy it to `reference-value` only when
     the policy has no rule for that use, and otherwise leave that rule as it is.
7. **Check.** Read every policy back. Each one that lists `signed-document` now
   lists `device-policy-statement` and `reference-value`, and from before the
   split also `key-service-signature`. Every rule that existed is as strict as in
   the saved copy. Then wait 30 seconds, so that no replica still holds a policy
   it read before the writes.
8. **Open again.** Let key traffic in, then give `crypto_policy:update` back.

To combine two rules for one use, take the stricter part of each field:

| Field | Combined |
|---|---|
| `allowed` | the names in both lists; when one list is empty, the other list |
| `min_strength`, `min_rsa_modulus`, `min_hash_output` | the higher value |
| `required_class` | the class that is set; two different classes permit nothing |
| `retired` | the names of both; for a name in both, no `verify_until` if one has none, otherwise the earlier one |

When the two lists have no name in common, or the classes differ, the combined
rule must permit nothing. Do not write an empty `allowed` for that: list one name
of the use in `allowed` and the same name in `retired` without a `verify_until`.

Traffic let in before step 7 is complete is not held to the old restriction.

To go back to the old version, freeze policy writes and stop the key traffic
again. While the new version still runs, write back every saved policy, the
operator policy first, each at its present revision. Use the copy of step 3 where
there is one, because the new version refuses the original. This takes out the
new uses the move added and brings back the rules as they were. A policy written
since the move is replaced as well: carry over by hand what must stay, in names
the old version knows. Read every policy back, then stop every new replica before
the first old one starts. Let traffic and policy writes in when only old replicas
run.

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
