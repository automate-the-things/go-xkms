# Cryptographic agility — CLI

> **Status: NORMATIVE** · Feature: `crypto-agility` · Repo: `go-xkms` · Last verified: 2026-12-27

Binary: `xkmsctl`. The `crypto-policy` verbs read and replace a crypto policy:
per use, the algorithms allowed, the minimum strength, the required class and
the retired names. What a policy means is
[`engineering.md`](engineering.md#4-policy); the policy document's fields and
the use names are in [`api.md`](api.md#the-policy-document).

| Verb | Purpose |
|---|---|
| `crypto-policy get` | Show a policy and its revision |
| `crypto-policy set` | Replace a policy |

## Flags

| Flag | Verbs | Type | Default | Purpose |
|---|---|---|---|---|
| `--scope` | both | string | `tenant` | `operator` (the policy that bounds every tenant) or `tenant` (a tenant's own, which can only narrow it) |
| `--tenant` | both | string | the caller's own tenant | names the caller's own tenant; any other is refused |
| `--file` | `set` | string | none (**required**) | JSON policy document |
| `--revision` | `set` | uint64 | `0` | the revision the write replaces; `0` when no policy is stored |

## Reading a policy

```
xkmsctl crypto-policy get --scope operator
```

Revision 0 means no policy is stored and the scope limits nothing. The text
output leaves out `min_rsa_modulus` and `min_hash_output`; `-o json` prints the
whole policy.

## Replacing a policy

```json
{
  "uses": [
    {
      "use": "signed-document",
      "allowed": ["ECDSA-SHA384", "ECDSA-SHA512"],
      "min_strength": 192
    }
  ]
}
```

```
xkmsctl crypto-policy set --scope tenant --revision 2 --file policy.json
```

`set` replaces the whole policy; a use the file leaves out has no limit in
that scope. Read the current revision with `crypto-policy get` first. The
write is refused when:

- the file has a field the API does not name, holds `null`, or has data after
  the document. This is checked before the server is called;
- `--revision` is not the stored revision, because someone else replaced the
  policy since you read it;
- a tenant policy allows something the operator's does not;
- the scope is `operator` and the caller is not a system-tenant identity;
- an operator policy, or the system tenant's own, would leave the CA key, a
  tenant issuer's key or a backend's sealing key unusable.
