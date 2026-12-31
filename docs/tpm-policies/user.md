# TPM Policies — User Guide

> **Status: NORMATIVE** · Feature: `tpm-policies` · Repo: `go-xkms` · Last verified: 2026-12-27

A TPM policy names the conditions under which many TPM keys and sealed objects
may be used. The common one is a platform state — a set of PCRs and their
values. The TPM refuses to use a key bound to a policy unless the policy is
satisfied, or the key's password is presented (for a policy with no password
condition of its own).

1. Enable the TPM2 backend (`backends.tpm2.enabled: true`). The TPM policy
   service starts with it.
2. Create a policy over the current state:
   `xkmsctl tpm policy create boot --pcrs 0,7`.
3. Bind keys to it: `xkmsctl --backend tpm2 key generate signer --key-type
   signing --key-algorithm ecdsa --tpm-policy boot`. A key created without
   `--tpm-policy` is bound to the built-in `platform` policy.
4. After an expected change (a firmware or kernel update), approve the new
   state from the signed reference values its provider publishes:
   `xkmsctl tpm policy update boot --branch branch-1 --reference-values
   image-v2.corim` (see [Updating without a lockout](#updating-without-a-lockout)).
   No key is re-created, and the server never reads live PCR values to do it.
5. To stop every key bound to a policy from working without its password,
   `xkmsctl tpm policy revoke boot`. A signed branch `update` approves again
   the branch it names, and that branch alone; the policy's other branches
   stay revoked. The CoRIM must then cover every PCR of that branch.
   `update boot` alone approves again every branch of a policy
   with no pcr condition, and is refused for a policy with one. So a revoked
   password or locality branch of a policy with a pcr condition cannot be
   approved again: bind its objects to a new policy to use that branch.
   A policy whose branch was approved again this way is approved in part.
   Each node reads and writes only the policies of its own TPM, so nodes of
   an earlier release sharing the store during a rolling upgrade never see
   it. Never downgrade the node holding it to a release that approves a
   policy only as a whole: that release reads the policy as revoked, so its
   revoke of it reports success and changes nothing, and its next
   re-approval approves every branch. Before such a downgrade, revoke the
   policy with this release.
   An update or a re-approval refuses a policy whose stored record is not one
   that creating a policy stores, and approves nothing. Bind its objects to a
   new policy.
   A policy created by a release that did not sign its branches keeps working
   and can be updated while the branch is approved. Once it is revoked,
   nothing proves which branches it was created with, so it cannot be approved
   again: create a new policy before you revoke it if its objects are still
   needed.
6. A policy can be deleted only when nothing is bound to it;
   `xkmsctl tpm policy objects boot` lists what is.

## Combining conditions

A policy can combine conditions. It is one or more *branches*; an object is
usable when **any** branch holds, and a branch holds when **all** of its
conditions do:

- **PCR values** — the selected PCRs hold the approved values;
- **password** — the object's password is presented;
- **locality** — the command comes from one of the chosen TPM localities.

```
# PCRs 0 and 7, or the object's password
xkmsctl tpm policy create boot-or-pin --branch 'pcr=sha256:0,7' --branch auth_value
# PCRs 0 and 7 and the password, from locality 0
xkmsctl tpm policy create strict --branch 'pcr=sha256:0,7;auth_value;locality=0'
```

- A key or sealed object bound to a policy with a password condition must
  have a password. That password then counts only inside the policy: it
  cannot bypass a "PCRs **and** password" branch on its own.
- Every branch has a name: give one with `name=` in the branch
  (`--branch 'name=current;pcr=0,7'`), or it is named `branch-1`,
  `branch-2`, ... in order.
- The branches are fixed at creation; a different structure is a new policy.
  `update --branch <name> --reference-values <corim>` sets one branch's PCR
  values from a signed CoRIM. `update` with neither flag only re-approves a
  policy that has no pcr condition, and is refused for one that has.
- `verify` reports every branch by name: whether its PCRs still match,
  whether it is approved, and the signed reference values it was approved for.

## Updating without a lockout

A platform update changes the PCR values, so a policy over the old values
would refuse the updated platform until someone re-approves it. With a branch
for the running image and one for the next, the update never locks objects
out:

1. Create the policy with two branches:
   `xkmsctl tpm policy create unlock --branch 'name=current;pcr=0,7' --branch 'name=next;pcr=0,7'`.
2. Before the update, approve `next` for the new image from the signed
   reference values (a CoRIM) its provider publishes:
   `xkmsctl tpm policy update unlock --branch next --reference-values image-v2.corim`.
   The server accepts only a CoRIM signed by its configured reference signer
   (`backends.tpm2.reference_signer`). Both the old and the new image now
   satisfy the policy. A PCR of the branch that the CoRIM does not cover keeps
   its approved value. If the branch was revoked, or no signed approval
   authenticates its stored values, the CoRIM must cover every PCR of the
   branch. The CoRIM must state digests in the branch's PCR bank; a `sha1`
   branch cannot be updated this way.
3. `xkmsctl tpm policy verify unlock` shows `next` approved for `image-v2`.
4. After the update, approve `current` the same way; the next update reuses
   `next`.

### Migrating from live re-capture

Before #2184, `xkmsctl tpm policy update <name>` (and `xkey tpm policy update
<name>`, the Go SDK's `TPMPolicyService.UpdatePolicy`, and the update call on
every transport) read the platform's live PCR values and re-approved them.
That path is gone: whoever controls the platform at update time could approve
it. To move a deployment:

1. Configure the reference signer whose CoRIMs you trust: on xkmsd,
   `backends.tpm2.reference_signer`; in xKey local mode, the PEM public key
   (or the CA certificates the signer's certificate chains to) in
   `tpm-reference-signer.pem` in the data directory, owned by the user xKey
   runs as and not writable by group or others. Without it every signed
   update is refused.
2. Replace each `update <name>` of a policy with a pcr condition by
   `update <name> --branch <branch> --reference-values <signed.corim>`, one
   call per branch. Branches created without `name=` are `branch-1`,
   `branch-2`, ...; `verify` lists them.
3. Keep `update <name>` with no flags only for policies with no pcr
   condition (password or locality only). In Go, call
   `TPMPolicyService.ReapprovePolicy` for those and `UpdateBranch` for a
   pcr branch. `UpdatePolicy` remains in its signed form only (branch and
   signed CoRIM, exactly as `UpdateBranch`).
4. In the TypeScript SDK, pass `{ branch, reference_values }` as the third
   argument of `tpmPolicies.update`.
- Every policy can carry a description:
  `xkmsctl tpm policy create boot --pcrs 0,7 --description "..."`, and
  `xkmsctl tpm policy describe boot "..."` to change it.

Tenants: each tenant has its own policies and keys. The system administrator
chooses a tenant's TPM mode with `xkmsctl tenant tpm-mode <tenant>
none|shared|vtpm`; a mode can change only while the tenant has no TPM keys,
sealed objects or policies.

## Rotating keys

Any key -- a TPM2 key included -- rotates the same way: `xkmsctl key rotate
<id>` creates a new version with the same algorithm, attributes and, for a TPM2
key, the same tenant scope and TPM policy, and makes it current. Nothing
referring to the key changes.

1. Sign and encrypt switch to the new version at once. The response reports
   it as `key_version`.
2. Older versions stay enabled, so signatures and ciphertext they produced
   still verify and decrypt without naming a version. AES-CBC and RSA
   PKCS#1 v1.5 ciphertext is the exception: once a key has two enabled
   versions, pass the `key_version` the encrypt reported
   (`xkmsctl key decrypt ... --key-version 1`). Keep it with the ciphertext.
3. `xkmsctl key versions <id>` shows every version. When nothing needs an old
   version any more, disable it (`key version disable <id> <n>`, reversible)
   or retire it (`key version retire <id> <n>`, which deletes it for good).
   The current version cannot be disabled or retired.
4. `xkmsctl key rotate-all` rotates every key of your tenant at once. It
   skips, and says why, keys that would not benefit: PIV slot keys, TPM2
   sealed objects and the barrier's seal key (each is used by its exact name,
   so a new version would never be used), and keys with a certificate (the
   certificate would stay on the old version). Rotate a certified key alone
   with `key rotate <id>` — which warns that the certificate must be
   re-issued — then re-issue the certificate for the new version.
5. Deleting a key deletes all its versions.

A key ID may not end in `--v` followed by digits: that suffix names versions.

## xKey

The xKey desktop app manages the same policies — on its connected server, or,
without one, on the machine's own TPM.

1. **TPM → Policies** lists the built-in `platform` policy and every named
   policy with the number of keys and sealed objects bound to it (click the
   number to see them). The panel says whether it is showing the local TPM
   or the connected server.
2. **Create Policy**: give it a name and, optionally, a description. In
   **Simple** mode choose the PCR bank and tick the PCRs. In **Advanced** mode
   add branches, each with an optional name (such as `current` and `next`)
   and any of PCR values, the object password and TPM localities (0-4). The
   PCR values are read from the TPM. A policy's details list its branches by
   name; picking a CoRIM file under a branch updates that branch from signed
   reference values, like `--branch <name> --reference-values`.
   `xkey tpm policy create boot --pcrs 0,7` (or `--branch ...`) does the same
   from the CLI. **Describe** changes a policy's description.
3. **Sealed Data → Seal New Data**: choose the TPM policy (the built-in
   platform policy by default, a named policy, or none) and, optionally, a
   password. With a policy and a password, the password still unseals the
   data after the platform state changes.
4. **Barrier auto-unseal**: switch on a policy's *Auto-unseal* toggle (or use
   Settings → Storage → Barrier Auto-Unseal) and enter the barrier password
   once. At startup the TPM releases it only while the platform is in the
   state the policy approves; otherwise xKey asks for the password. From the
   CLI: `xkey tpm policy auto-unseal boot`.
5. After a trusted firmware or kernel update, **Verify** shows, per branch,
   which PCRs changed and **Update** approves a branch from a signed
   CoRIM (a policy with no pcr condition is approved again as it is); nothing is re-sealed or
   re-keyed. **Revoke** stops every object bound to the policy from opening
   without its password.
6. **Delete** is refused, listing the objects, while anything — the barrier
   auto-unseal password included — is bound to the policy.
7. **Rotate Authority** replaces the TPM-resident key that approves the
   policies; every policy is re-approved and nothing is re-keyed.
