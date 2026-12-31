# TPM Policies and TPM Tenancy — Architecture

> **Status: NORMATIVE** · Feature: `tpm-policies` · Repo: `go-xkms` · Last verified: 2026-12-27

This is the design for named TPM policies that many keys and sealed objects
share, for a registry that records which keys use which policy, and for
per-tenant TPM modes. It replaces the former PCR snapshot store `pkg/seal/policy`,
xKey's `pcr_policy` store and xKey's `PlatformPolicyService`.

## The problem

A TPM cannot report which policy an object was created under. It only compares
an object's `authPolicy` digest with the digest a session reaches. Before this feature:

- A key had one policy switch, `KeyAttributes.PlatformPolicy`. Its value was
  the fixed platform policy `PolicyOR(PolicyPCR(sealing PCR set), PolicyAuthValue)`.
  There was no way to choose another policy.
- A seal request's PCR selection was copied into `TPMAttributes.PCRSelection`
  and never turned into an `authPolicy`. A "PCR-bound" sealed object was not
  bound to those PCRs. REST, gRPC and MCP did not even carry the field.
- `pkg/seal/policy` stored PCR values and compared them. Nothing used it to
  create or authorize an object.
- A policy digest built directly from PCR values changes whenever those values
  change. Every object created under it must then be re-created, which a
  non-exportable key cannot survive.
- TPM2 key blobs were stored by CN alone. Two tenants that used the same CN
  collided, and a tenant could not list its own TPM2 keys.

## Object model

| Object | Identity | Contents | Mutability |
|---|---|---|---|
| **Scope** | tenant ID (`system` for the platform) | TPM mode, storage key, policy authority, revocation counter | created once per tenant TPM mode |
| **Policy authority** | one per scope | a TPM-resident, non-exportable ECDSA P-256 signing key | replaced by an authority rotation; no object is re-keyed |
| **Revocation counter** | one NV counter index per scope | a monotonically increasing `epoch` | increments on every policy update or revocation |
| **Named policy** | `(scope, name)` | the branches with their conditions and captured PCR values, `policyRef`, one current approval per branch, `auto_unseal` flag | the name and `policyRef` never change; an approval is replaced by an update |
| **Approval** | `(scope, name, epoch)` | `approvedPolicy` digest and the authority's signature over it | immutable; superseded by the next epoch |
| **Assignment** | `(scope, object ID)` | policy name, `policyRef`, authority Name, and the key's `authPolicy` digest at creation | written at creation, removed with the object |

`platform` is a built-in named policy in every scope. It is today's platform
policy (the sealing PCR set `tpm2.Config.PlatformPCRs`, default {7, 11}, in
the platform bank, OR the object's auth value), with no
authority and no approval. It cannot be created, updated or deleted. It is the
default when a caller names no policy. It replaces `KeyAttributes.PlatformPolicy`,
the key backend's `platform_policy` setting and the probe's `PlatformPolicy`.
The platform store's sealer keeps its flag only if something outside key
creation still needs it; otherwise it uses `platform` too.

### What an object is bound to

An object that uses a named policy `P` in scope `S` is created with:

```
authPolicy = PolicyOR(PolicyAuthorizeNV(index(P)), PolicyAuthValue)
index(P)   = PolicyAuthorize(policyRef(P), keySign = Name(authority(S)))   -- as TPMT_HA
```

- `policyRef(P)` is `SHA-256("xkms/tpm-policy/v1" ‖ scope ‖ 0x00 ‖ name)`. The
  authority's signature covers both the approved digest and the reference, so
  an approval for one policy cannot authorize an object bound to another.
- The object's `authPolicy` does not contain PCR values. The PCR values live in
  the approval, and that is why an update needs no re-key.
- `PolicyAuthValue` is the second branch, as in `platform`. The key password
  stays a separate field on the key.
- An object with **no** auth value gets the `PolicyAuthorizeNV` branch alone.
  An OR branch that an empty password satisfies would bypass the policy.
- Named-policy objects are created with `userWithAuth` clear, so the policy is
  the only way to authorize them. The password path is the `PolicyAuthValue`
  branch.
- The TPM refuses a policy whose hash differs from the object's name
  algorithm. That mismatch is refused at creation with `ErrPolicyHashMismatch`.

An approval for `P` at epoch `e` signs:

```
approvedPolicy = PolicyPCR(selection(P), digest(values(P)))
               → PolicyNV(counter(S), operandB = e, offset 0, TPM_EO_EQ)
aHash          = H(approvedPolicy ‖ policyRef(P))
signature      = Sign(authority(S), aHash)
```

### Composite policies and descriptions

Named policies can combine conditions beyond
PCR-or-password, and carry a free-text description.

- A named policy is an **OR of branches**. Each branch is an **AND of
  conditions**:
  - `pcr`: a bank and a selection, with values captured live;
  - `auth_value`: the object's password must be presented;
  - `locality`: the set of TPM localities the command may come from.

  xKey's old AND/OR composites map onto this directly: AND is one branch
  holding every condition, and OR is one branch per condition. A policy
  created with just a bank and PCRs is one branch holding one `pcr`
  condition.
- The authority signs **one approval per branch**. Each covers
  `approvedPolicy = the branch's assertions → PolicyNV(counter == epoch)` for
  the same `policyRef`. `PolicyAuthorize` accepts any approval the authority
  signed for that reference, so the OR needs no `PolicyOR` inside the
  approved policy.
- At use, the session tries the branches in order.
  - A branch with an `auth_value` condition is tried only when a password was
    supplied, so the dictionary-attack counter is never spent on a guess.
  - A branch whose `PolicyPCR` or `PolicyLocality` fails moves on to the next.
  - If no branch succeeds, the typed errors from the branches tried are
    returned.
- **Structure is immutable.** An update replaces the PCR values of one named
  branch's `pcr` condition from a signed CoRIM (see
  [Branch update from signed reference values](#branch-update-from-signed-reference-values)),
  re-signs, and never changes the branches. A different
  structure is a new policy plus a re-key. The authority signs the structure
  when the policy is created, and nothing approves a branch again without
  that signature or a current approval of the branch (see
  [Stored structure](#branch-update-from-signed-reference-values)).
- **The object's own password branch.** The outer
  `PolicyOR(PolicyAuthorizeNV, PolicyAuthValue)` exists only when the object
  has a password **and** its policy has no `auth_value` condition. When the
  policy has one, the password counts only inside that policy's branches.
  Otherwise the password alone would bypass a "PCR **and** password" policy.
- `description` is free text, which can be updated at any time.

### Using an object (sign, decrypt, ECDH, unseal)

The session code (`pkg/tpm2/session.go`, `createKeySession`) chooses a branch
from the assignment:

- **Approved branch, no password:**
  1. `PolicyPCR(selection, values)`
  2. `PolicyNV(counter, e, EQ)`
  3. `PolicyGetDigest`
  4. `VerifySignature(authority, aHash, signature)`, which yields a ticket
  5. `PolicyAuthorize(approvedPolicy, policyRef, Name(authority), ticket)`
  6. `PolicyAuthorizeNV(index(P))`
  7. `PolicyOR`, when the object has an auth-value branch
- **Password branch:** `PolicyAuthValue`, then `PolicyOR`, with the object's
  auth value in an HMAC-bound session. This matches the platform policy's PIN
  branch today.

The TPM enforces both "the live PCRs equal the approved values" and "the
approval is current". The server makes no software comparison.

## Policy-authority lifecycle

1. **Binding record.** Each object stores a binding record beside its blobs
   (`.tpmpolicy`, format `XTPB` v3, `pkg/tpm2/store/tpm_policy_binding.go:56`):
   scope, policy, index, hash, whether it has an outer auth-value branch,
   whether the policy has an `auth_value` condition, the scope authority's
   public area (`TPM2B_PUBLIC`) and the policy's current approvals
   (`tpm_policy_binding.go:114,118`). A revoked policy's record carries
   neither. Older versions do not decode. The session code reads this
   record, not the caller's attributes. See
   [Offline authorization](#offline-authorization).
2. **Scope creation** runs when a tenant's `tpm.mode` becomes `shared` or
   `vtpm`, and at first boot for `system`. It creates the scope's storage
   key, then the authority under it, then the counter, and writes the scope
   record.
3. **Authority key:**
   - It is an ECDSA P-256 signing child of the scope's storage key, with
     `fixedTPM | fixedParent | sensitiveDataOrigin`, so it is non-exportable.
     It signs only approval digests that xkms computes itself; callers never
     reach it.
   - It is bound to the `platform` policy and has a random 32-byte auth value.
     That value lives in the scope's sealed secrets behind the barrier.
   - Its public area and Name are recorded in the scope record. Every approval
     is verified against that Name.
4. **Signing** happens only inside xkms, on policy create and update. A caller
   never supplies a signature.
5. **Rotation** is required. See
   [Authority rotation](#authority-rotation).

## Authority rotation

**Feasibility.** Rotation uses `TPM2_PolicyAuthorizeNV` indirection: an object
binds to an NV index, and the NV index names the current authority, so writing
the index moves every bound object to a new authority without re-keying.
PolicyAuthorizeNV support:

| TPM | Revision | PolicyAuthorizeNV |
|---|---|---|
| go-tpm-tools simulator (MSFT) | 1.54 | advertised; runs, and the session digest equals the trial digest |
| swtpm 0.7.3 (libtpms) | 1.64 | advertised; runs, and the session digest equals the trial digest |
| production vTPM host (IBM firmware 2024-01-25) | 1.83 | advertised (capability query only) |

go-tpm v0.9.8 implements `PolicyAuthorizeNV`, including its trial `Update`.

**The gap in one index per tenant.** `PolicyAuthorizeNV` checks that the
session's current digest equals the digest stored in the index, then *resets*
the digest to `H(0 ‖ CC_PolicyAuthorizeNV ‖ Name(index))`. `PolicyAuthorize`
resets it the same way. An object's `authPolicy` therefore records only which
index it follows. If every object of a tenant follows one index, all of them
share one `authPolicy`, and the TPM would accept any current approval of that
tenant for any of its objects. The object-to-policy binding would then be
enforced only in software. Three ways to keep the TPM enforcing it:

| Option | Object binds to | Stored in NV | Update or rotation cost | NV cost on the physical TPM |
|---|---|---|---|---|
| **A** (chosen, built) | `PolicyAuthorizeNV(index(P))`, one index per named policy | `PolicyAuthorize(authority, policyRef(P))` digest | rotation rewrites each of the tenant's policy indices; an update re-signs the tenant's policies (a few) | one index per named policy, plus one counter per tenant |
| B | `PolicyAuthorizeNV(index(tenant))` | `PolicyAuthorize(authority, tenantRef)` digest | approvals are per object (`PolicyNameHash(object Name)`), so every update or rotation re-signs every object of the tenant | one index plus one counter per tenant |
| C | same as B | same as B | same as A | same as B, but the object-to-policy binding is enforced only by the registry |

Option A keeps the session code simple and updates cheap. Its NV use is bounded
by the number of named policies, not objects, and `vtpm` tenants spend their
own vTPM's NV. The policy indices and the tenant counter are written with an
`AUTHWRITE` secret held in the scope record. The authority never controls its
own replacement.

**Rotation steps (option A):**
1. Read every policy index the TPM holds and match each to the policy whose
   `PolicyAuthorize` digest it stores (`policyIndexes`,
   `pkg/tpm2/policy/stored.go:282`). A record that names an index holding
   another policy's digest, or none, refuses the rotation with
   `*StoredPolicyError` before anything changes (`checkIndexes`,
   `stored.go:373`). If the TPM holds a policy index that no record of the
   scope explains, as when a record is lost, the counter is incremented
   first (`endUnexplainedApprovals`, `stored.go:435`): that index keeps
   naming `k`, so the counter is what ends the approvals exported for it.
2. Create authority `k+1`.
3. For each policy, write the indices the TPM holds for it with
   `PolicyAuthorize(authority k+1, policyRef(P))`, and never an index of
   another policy.
4. Sign every policy's definition and current approvals with `k+1`.
5. Store the scope record and the approvals in the registry.
6. Flush and evict authority `k`.

Approvals signed by `k` no longer match any index, so rotation also revokes
them, the ones exported to an object's binding record included
(`TestService_RotationEndsEveryExportedApproval`). If the process crashes
after the first index write, `k` and `k+1` are both recorded as `rotating`,
and startup finishes the remaining writes. It repeats the search for an index
no record explains first, so a record lost since the rotation started keeps no
approval alive either
(`TestService_ReopenedRotationEndsEveryExportedApproval`).

**Tenant key rotation** gives a tenant's keys new versions under the same
scope and keeps the old ones for verify and decrypt until they are retired. It
is a service-layer version model on every backend (`pkg/keyversion`,
`pkg/xkms/key_versions.go`), described in [Key versions](#key-versions).

## Key versions

A service-layer version model on
every backend, with interoperability with standard tooling first.

- **A version is its own backend key.** Version 1 is the key as generated,
  under its own name `K`. Version `n > 1` is the backend key `K--v<n>`, a name
  users cannot create (`--v<digits>` suffixes are reserved).
  - `RotateKey(K)` creates `K--v<n+1>` with the same algorithm and attributes.
    For TPM2 it also keeps the same tenant scope and TPM policy. It then makes
    that version current.
  - A key rotates this way on every backend, including a non-exportable TPM2
    key.
- **Version records** are go-qrdb DAO entities in the `keyversion`
  database, named `{tenant}/<backend>/<keyID>`. Each holds the current version
  and, per version, its state (`enabled`, `disabled`, `retired`) and creation
  time. A key without a record is version 1, alone and enabled.
  - `ListKeyVersions`, `Enable/DisableKeyVersion` and
    `Enable/DisableAllKeyVersions` (declared in the proto, now implemented) plus
    `RetireKeyVersion` work on them.
  - The current version cannot be disabled or retired; rotate first.
  - A retired version's backend key is deleted, and it can never be
    re-enabled.
  - `RotateScopeKeys(tenant)` rotates every key in the tenant's scope and
    reports each key's result.
  - Listings show a key once, under `K`, never its `K--v<n>` versions.
- **Sign and encrypt** always use the current version. They return
  `key_version` as response metadata beside the output, never inside it.

### No envelope

Every output stays in its standard format: raw, X.509/CSR, SSH, JWS and git
signatures, RSA ciphertext, and AES output. The version travels only as the
`key_version` field.

- xkms-sealed data already carries its own metadata (`SealedData`), so its
  version is recorded there, not in the bytes.
- Standard formats plus metadata cover every case, so no envelope is built.
- A magic prefix could not be made unambiguous in any case. xkms returns AES
  output raw (and CBC must stay PKCS#11-compatible), and raw ciphertext can
  begin with any byte string.

### Choosing the version on verify and decrypt

| Input | `key_version` given | `key_version` absent |
|---|---|---|
| Any signature (ECDSA, Ed25519, RSA PSS/PKCS#1 v1.5) | that version | try the enabled versions, newest first. These are public-key checks, and a false accept is cryptographically negligible. |
| AEAD ciphertext (AES-GCM, ChaCha20-Poly1305, XChaCha20-Poly1305) | that version | try the enabled versions, newest first. The authentication tag makes a wrong key fail. |
| RSA-OAEP ciphertext, including ciphertext produced outside xkms | that version | try the enabled versions, newest first (approved). OAEP's padding check makes a wrong key fail. |
| AES-CBC (`cbc`, `cbc-pad`) and RSA PKCS#1 v1.5 ciphertext | that version | the one enabled version if there is exactly one; otherwise `*KeyVersionRequiredError` |

The last row is a refusal, not a guess. A wrong key under unpadded CBC
decrypts silently to garbage. CBC with padding, and PKCS#1 v1.5, pass their
padding check by chance often enough to return wrong plaintext, and trying keys
one after another is a padding oracle. The caller keeps `key_version` from the
encrypt response.

## NV counter and revocation

- Each scope has one NV index of type `TPM_NT_COUNTER`, and each named policy
  has one ordinary NV index holding a `TPMT_HA` digest. Both use the same
  attributes:
  - `AUTHWRITE`, with the index's auth value set to a random write secret held
    (sealed) in the scope record. Only xkms can update, rotate or revoke.
  - `POLICYREAD`, with the read policy
    `PolicyOR(PolicyCommandCode(NV_Read), PolicyCommandCode(X))`. X is
    `PolicyAuthorizeNV` for a policy index and `PolicyNV` for the counter.
    Using an object therefore needs no secret, and the index cannot be read
    for any other purpose.
    `AUTHREAD` would check reads against the write secret. An empty auth value
    would leave the index writable by anyone.
  - `NO_DA`: the secret is random, so dictionary-attack lockout would only
    let one caller lock the TPM for every tenant.
- The first write sets `TPMA_NV_WRITTEN`, which changes the index's Name. An
  object is bound to the Name read after that write, and creating an object
  against an unwritten index is refused.
- Every index comes from the owner range `0x01500000–0x015FFFFF`: the service
  takes the lowest free one on the scope's TPM (`defineIndex`,
  `pkg/tpm2/policy/scope.go`). A vTPM scope allocates the same way, in its own
  TPM.
- **Update of `P`:**
  1. For a branch with a pcr condition, verify the signed CoRIM and predict
     the branch's PCR values from it (see
     [Branch update from signed reference values](#branch-update-from-signed-reference-values)).
     A policy without a pcr condition is re-approved as it stands
     (`ReapprovePolicy`).
  2. Increment the counter to `e+1`.
  3. Re-sign every policy in the scope at `e+1`. Policies other than `P` keep
     their PCR values.
  4. Store the new approvals in the registry.
- **Revoke** increments the counter and re-signs every policy except the
  revoked one. The revoked policy then has no current approval, so its objects
  answer only to their password branch until the policy is updated again.
- **Replay:** an approval signed at epoch `e` contains `PolicyNV(… = e)`. After
  the increment `PolicyNV` fails, so the old approval cannot be replayed. The
  TPM refuses it, not software.
- **Crash between steps 2 and 4:** the counter is ahead of the stored
  approvals, so every approved branch fails closed. On start, the service finds
  `stored epoch < counter` and re-signs at the counter's value. That is safe
  because the stored PCR values are the ones already approved.
- **Capacity:** each shared-mode tenant costs one physical NV index for its
  counter and one for each named policy. When the TPM's NV is full, the create
  fails with `ErrTPMNVExhausted`. A `vtpm` tenant uses its own vTPM's NV.

## Registry

The registry is three go-qrdb DAO entity types in the database
`tpmpolicy.DatabaseName` (`tpmpolicy`). The composition root opens that
database on its datastore and passes the DAO factory serving it
(`compose.TPMPolicyParams.DAOs`): xkmsd's datastore creates it on the
configured engine or the remote cluster, an embedding host's datastore does
the same on the host's client, and xKey's local mode serves it from the store
in `<data dir>/tpm-policies`.

| Entity type | Natural key | Holds |
|---|---|---|
| `tpm_scopes` | `<node>/<tenant>/` | the scope record (mode, handles, authority public, counter index, epoch) |
| `tpm_policies` | `<node>/<tenant>/<name>` | the named policy and its current approval |
| `tpm_assignments` | `<node>/<tenant>/<objectID>` | object → policy (name, policyRef, authority Name, authPolicy digest) |

- An entity's ID is the hash of its natural key, so a record is read and
  replaced by key, and `CreatePolicy` is a create-if-absent that refuses an
  existing name with `ErrPolicyExists`.
- Every entity also carries its tenant and its node. Listing filters on both,
  and the natural key is prefixed with the node and the tenant's root
  (`pkg/tpm2/policy/registry.go:159`), so one tenant never reads another's
  records and nodes sharing the database never read or overwrite each
  other's. Each node's records describe its own TPM.
- `<node>` is the deployment's node ID, passed to `NewRegistry`
  (`registry.go:61`) through `compose.TPMPolicyParams.NodeID`
  (`pkg/compose/builders.go:591`). xkmsd passes `cluster.node_id`
  (`pkg/server/backend_tpm2.go:159`), which is 0 on a single node. `pkg/localtpm`
  (`pkg/localtpm/localtpm.go:190`) and the embedding host (`pkg/compose/compose.go:315`)
  have no node ID and use 0.
- `DeletePolicy` refuses with `*PolicyInUseError{Policy, Objects}` while an
  assignment names the policy, and lists the object IDs.
- A store failure is a `*StoreError{Op, Key, Err}`, never a not-found answer.
- A policy record names the policy it holds. `Registry.Policy` refuses one
  that holds a policy of another name with `*StoredPolicyError`, and a
  re-sign or an authority rotation writes back only the record stored under
  each policy's own name (`Service.storedPolicies`,
  `pkg/tpm2/policy/stored.go:259`), so each policy keeps its own record
  (`TestService_RefusesARecordOfAnotherPolicy`,
  `TestService_RevokeRenewsNoApprovalOfTheRevokedPolicy`). A list returns
  only policies stored under their own names, and logs any other record
  (`TestService_ListOmitsAMisplacedRecord`).
- A revoke by name completes whatever record the name holds (`revokeName`,
  `pkg/tpm2/policy/service.go:629`; `TestService_RevokeCompletesForAnyRecord`).
  When the record cannot show that the policy is already revoked, each call
  increments the scope's counter, so an approval exported for the policy ends
  with it (`TestService_RevokeEndsAnExportedApprovalWhateverTheRecord`,
  `TestService_RepeatedRevokeOfAMisplacedRecordMovesTheCounter`).
- The TPM, not the record, says which NV index is a policy's: an index is the
  policy's when it stores the digest of the scope's authority and the
  policy's own scope and name. A rotation writes only those indices
  (`TestService_RotationWritesTheIndexFromThePolicysName`,
  `TestService_RotationRefusesTheIndexOfAnotherPolicy`), and a delete
  undefines only those (`TestService_DeleteKeepsTheIndexOfAnotherPolicy`).
- A policy cannot be updated in a way that changes its selection or bank.
  Doing that means creating a new policy and re-keying, because the `policyRef`
  would still match but the meaning would silently change. `update` replaces
  values only.
- An object ID is `<kind>/<CN>`, where kind is `key` or `sealed`, inside the
  scope. The registry key and the TPM blob's natural key (`<tenant>/<CN>/<ext>`,
  a `TPMBlob` entity in the `tpm2` database) both include the tenant, which
  closes the CN collision.

## Tenancy modes

The physical TPM belongs to the system tenant. `tpm.mode` is kept in the
xkms-owned scope record (the tenant's `tpm_scopes` entity), and only the
system administrator can set it:

| Mode | Where the tenant's TPM objects live | Isolation |
|---|---|---|
| `none` | nowhere; the tenant cannot create TPM2 keys, sealed objects or policies | n/a |
| `shared` (default) | physical TPM, under a per-tenant storage key that is a child of the Platform SRK | The tenant storage key's auth value is a random secret in the tenant's scope record. Blobs are under the tenant's prefix. One tenant cannot load another's objects, because it cannot authorize the other's parent. |
| `vtpm` | a per-tenant vTPM (swtpm) that the node runs | a separate TPM: its own EK, SRK, authority, counter and NV |

- The system tenant always uses the physical TPM, and its scope's storage key
  is the Platform SRK.
- A mode change is allowed only when the tenant's scope holds no objects and no
  policies other than `platform`. TPM objects cannot move between TPMs, so any
  other transition is refused with `*ScopeInUseError`.
- A mode change that fails part way is recorded in the scope record. Operations
  that open the scope's TPM, and new assignments, are refused until the mode is
  set again, to the new mode or the old one. Reading the recorded policies and
  assignments still works, and so does removing an assignment. Setting the mode
  again finishes the removal: a resource already gone counts as removed, and
  only the scope's own NV index is removed.
- In `shared` and `vtpm` modes, `platform` means the tenant's own TPM's
  platform policy. For `shared` that is the physical TPM's.
- Scoping follows the plan's model: policies and the registry are
  tenant-shared, under the node and the tenant (see [Registry](#registry)). There is no user-personal
  TPM policy, because an authority is per tenant.

### vTPM mode: swtpm management

`swtpm` (on libtpms) must be installed on the host. The CI image
(`Dockerfile.ci`) and the devcontainer image
(`build/docker/devcontainer/Dockerfile`) install the distribution's package,
without a pinned version. The node runs it as a **managed child
process** rather than a sidecar container, because:

- xkmsd already owns the TPM lifecycle, and a process needs no container
  runtime on bare-metal nodes;
- the state-encryption key reaches swtpm over an inherited file descriptor
  (`--key fd=N,mode=aes-256-cbc`) and never touches disk;
- a sidecar would need the key shipped across a container boundary, and a
  second supervisor to restart it.

An embedding host that runs in containers (quicbaas) still gets a process
inside its own container.

- **Supervisor:** `pkg/tpm2/vtpm`. It exposes `Manager.Start(tenant)`, `Stop`,
  `Status` and `Transport(tenant) (transport.TPMCloser, error)`.
  - It runs `swtpm socket --tpm2 --tpmstate dir=<state dir>,mode=0600
    --server type=unixio,fd=<n> --flags not-need-init,startup-clear --key
    fd=<n>,mode=aes-256-cbc,format=binary --log level=0`. The manager binds the
    command socket itself and passes the listener to swtpm as a file
    descriptor. A `qemu` instance gets `--ctrl type=unixio,fd=<n>` in place of
    `--server` and `--flags`.
  - It restarts the process with backoff, and reconnects clients by reopening
    the socket. A restart is not visible through `Status` or `Transport` as
    running until the replacement actually answers a TPM command
    -- the same readiness wait the first `Start` performs --
    so a client never uses a socket swtpm does not serve yet.
  - `Stop` sends SIGTERM, on which swtpm saves its state, waits up to 5
    seconds, then sends SIGKILL and waits up to 5 seconds more. It sends
    SIGKILL at once if SIGTERM cannot be sent. If the process is still not
    known to have ended, `Stop` returns a `*StopError` with the cause and
    the manager keeps the vTPM: it does not restart it, refuses a start of
    the same ID with a `*StartError` until the process has ended, and
    accepts another `Stop`, also after `Close`. If SIGKILL ended the process
    after SIGTERM could not be sent, `Stop` returns a `*StopError` as well,
    but the vTPM is no longer tracked and its ID is free: `Status` then
    reports PID 0 and a second `Stop` returns `ErrNotRunning`.
    `StopInstance` has the same bound. A process that never became ready, at
    a start or a restart, is killed and gets the same 5 seconds; nothing
    replaces it before it has ended.
  - The bound of a stop, about 10 seconds, counts from the moment a start in
    progress is over. A start of any vTPM holds the manager while it unseals
    the state key, waits for the vTPM to answer and, if it never does, ends
    its process; `Stop`, `StopInstance`, `Close`, `Status` and `Transport`
    wait for it.
  - **Named instances** run beside the tenant vTPMs (`StartInstance`,
    `StopInstance`, `InstanceStatus`, `InstanceTransport`). Each has its own
    ID `instance:<name>` (no tenant can take it, since a tenant ID with `:`
    is refused), its own state
    directory and state key, and its own user (`InstanceSpec.RunAs`): not
    root, not the manager's own user or group (`ErrRunAsShared`), and not a
    user another instance is bound to. The generation record binds the name
    to its user, so a later start as a different user is refused before
    anything is created, and a start of a running instance as another user
    is refused with `ErrRunAsConflict`. The manager owns the instance's
    socket directory, which is 0700, or 0711 in `qemu` mode so that QEMU,
    running as the instance's user, can reach the control socket. The user
    owns the 0600 socket in it, and its 0700 state directory only while its
    process runs:
    from each exit until the next start has checked the state, the manager
    owns it (it is parked), and every regular state file in it is the
    manager's, 0600; a hard-linked state file is refused. Named instances
    live under manager-owned `:instances` parents in the state and run
    directories (0711, search access only); the state and run directories
    themselves are never opened up. The user a name was started as stays
    bound to it for as long as its state exists. A second manager on the
    same state directory is refused (`ErrManagerLocked`). A tenant scope
    named `instance:<name>` is refused by the policy service
    (`ErrReservedScope`), so a tenant never shares an instance's state key.
    A state or run directory or ID containing a comma is
    refused, since it would split swtpm's options. Named instances are not
    supported on Windows (`ErrRunAsUnsupported`). It runs in one of
    two modes: `server` (a command socket; swtpm initializes the TPM) or
    `qemu` (only the `--ctrl` control socket, which a QEMU `tpm-emulator`
    chardev connects to; QEMU initializes the TPM). Starting a running
    instance in the other mode is refused with `ErrModeConflict`. QEMU runs
    as the instance's user, so a `qemu` start is refused with
    `ErrSocketUnreachable` unless that user can search every directory from
    `/` down to `<RunDir>/:instances`; a RunDir the manager creates is
    0711.
  - State files and sockets are created 0600.
  - **Generations (named instances):** every exit of a named instance's
    process, a stop or a crash, parks the state directory and records the
    next generation, the instance's user and the SHA-256 digest of the state
    it left (a manager-only 0700 store,
    `<data>/vtpm/:generations/<id>.json`, written durably: a temporary
    file, synced, renamed, then the directory synced), authenticated by an HMAC-SHA256
    under a key derived from the instance's state key, which is sealed under
    `vtpm-state`. The instance ID stays held until that record is written,
    and a start after a failed restart reports the failure. Every start
    durably writes an `<id>.unrecorded` marker before the state is handed
    to swtpm, and refuses to start if it cannot. The marker is removed only
    once the exit is recorded, so an exit whose record could not be written,
    or a manager that died while the instance ran, leaves it (kept in memory
    as well if it cannot be written again). Every later start is then
    refused with `*StateMismatchError` (`Unrecorded`) until an operator
    resolves it. `Close` stops one vTPM after another, each within the bound
    of `Stop`, counted from the moment a start in progress is over. It waits
    for every stop in flight, and reports every failure, including a process
    that is not known to have ended; a later `Close` tries again to end those
    that remain and reports them, and returns nil once none does. A `Stop` of
    a vTPM that waits its turn in `Close` returns `ErrNotRunning`. The digest
    refuses a link or other non-regular entry in the state directory and a
    state file over 16 MiB. Tenant vTPMs keep no record, so state written
    before records existed still starts. A start unseals the key first, then
    checks the record and the parked state, and hands the directory to the
    instance's user just before swtpm starts. A start over state whose digest
    differs from the record (an older state file swapped in while the
    instance was stopped), over state with no record, or with a record
    whose state is gone is refused with `*StateMismatchError`; a record that
    cannot be read, does not carry its MAC (`ErrRecordNotAuthentic`) or
    names another user refuses the start with `*GenerationError`.
    **What the record does not stop:** it is not a monotonic counter.
    Restoring the state directory and its record together from an older
    copy (a disk or backup restore) is not detected, since both were
    written by the manager. While the process runs, its own user, and in
    `qemu` mode the QEMU client of the control socket (which can also set
    swtpm's state blobs), can replace the state, and the next exit records
    whatever the process left: the instance's user and its QEMU client are
    trusted with that instance's state. The record detects changes made
    outside a running instance by anyone without the sealed key.
- **State key:** a random 32 bytes created when the tenant's scope is created,
  and sealed under `vtpm-state`, a named policy in the system scope. It is
  stored in the system scope's storage and unsealed by the node at start. A
  vTPM's state cannot be read on a different platform, and a firmware change is
  handled by updating `vtpm-state` rather than by losing the vTPMs. A named
  instance's key is sealed the same way by
  `Service.EnsureInstanceStateKey(name)`, under the ID `instance:<name>`
  and the object name `vtpm-instance-state-<name>`. It never overwrites a
  key: a key with only some of its sealed blobs is refused
  (`ErrStateKeyIncomplete`) and one whose blobs survive but whose policy
  binding is gone is refused (`ErrStateKeyUnbound`), since state may be
  encrypted under it. The manager clears its copy of a key once swtpm has
  it.
  On a host boot outside the policy the key does not unseal, and the start
  fails with a typed error (`*SecretsError`, or `*vtpm.StateKeyError` from
  the Manager).
- **Changes for existing tenants:** when upgrading from a release before
  named instances moved to `instance:`:
  - `validateTenant` refuses a tenant ID that is empty, `.` or `..`, or
    contains `/`, `\`, `,` or `:`. `:` is new; `_instance-<name>` and
    `_generations` are ordinary tenant IDs again. At start the manager logs
    an error (`vTPM state directory collides`) naming every entry of the
    state directory whose ID is now refused; move or remove those by hand,
    since the manager cannot tell whose state they hold. An entry the old
    layout used (`_generations`, `_instance-*`) is not named: it is read as
    that tenant's state, so move any the old release left before a tenant
    takes the ID.
  - A named instance's swtpm runs with an environment of `PATH` and `TZ`
    only; a tenant vTPM runs as the manager and inherits its environment,
    as before.
  - `Start` on a supervised tenant whose restart failed returns that
    failure instead of reporting success.
  - Policy: a scope named `instance:<name>` is refused with
    `ErrReservedScope`; `EnsureInstanceStateKey` seals under
    `vtpm-instance-state-<name>` and never replaces a key
    (`ErrStateKeyIncomplete`, `ErrStateKeyUnbound`); an instance ID's key
    is unsealed on each start.
  - Layout and modes: tenant state stays `<StateDir>/<id>`. Named
    instances use `<StateDir>/:instances/<name>` (parent 0711, state
    directory 0700, files 0600) and `<RunDir>/:instances/<name>` (the
    manager's, 0700, or 0711 in `qemu` mode; sockets 0600); records and markers live in the 0700
    `<StateDir>/:generations` (`<id>.json`, `<id>.uid`,
    `<id>.unrecorded`); the manager locks are
    `<StateDir>/:instances/:manager.lock` and
    `<RunDir>/:instances/:manager.lock` (0600). A second manager on either
    directory is refused with `ErrManagerLocked`. Every named instance's
    swtpm inherits both locks, so they stay held while it runs, also after
    the manager that started it has exited.
- **First start:** xkms provisions the new vTPM with the physical TPM's EK, SRK
  and platform-PCR configuration (`tpm2.ProvisionFresh`), then creates the
  tenant's authority and the counter.
- **Tests:**
  - The in-process go-tpm-tools simulator is a process-wide singleton (one
    instance at a time), so it cannot stand in for a physical TPM and a vTPM
    at the same time.
  - The start and stop test therefore runs real `swtpm` from `make test`,
    because the binary is a declared test dependency.
  - Every policy test runs on the simulator behind the same
    `TrustedPlatformModule` interface.

## xKey parity

xKey uses the same package, `pkg/tpm2/policy`, re-exported through `sdk/go`:

- **Local mode:** the `system` scope over xKey's own TPM. The registry's
  database is served from xKey's store under `<dataDir>/tpm-policies`. This replaces
  `go-xkey/pkg/pcr_policy`, `PlatformPolicyService` and the `platform.policy` file.
- **Connected mode:** the same service calls go through `transport.Client`
  against the server.
- **Barrier auto-unseal:** becomes the named policy's `auto_unseal` attribute.
  At most one policy per scope carries it. `BarrierAutoUnsealService` reads it
  from the registry, and unseals through a real policy session instead of
  comparing PCRs in software.
- **Seal service:** the `none | password | platform_policy | custom_pcr` policy
  types become "no policy" or "a named policy (default `platform`)", with an
  optional password.

## APIs

One service, `tpmpolicy.Service`. It is the only business-logic entry point,
and every transport calls it through `XKMSService`.

| Operation | REST | gRPC | MCP | CLI (`xkmsctl` / `xkey`) |
|---|---|---|---|---|
| Create a policy (captures live PCRs) | `POST /api/v1/tpm/policies` | `TPMPolicyCreate` | `tpm.policy.create` | `tpm policy create <name> --pcrs 0,7 --bank sha256 [--auto-unseal]` |
| List or get | `GET /api/v1/tpm/policies[/{name}]` | `TPMPolicyList/Get` | `tpm.policy.list/get` | `tpm policy list/get` |
| Update (signed branch update, re-approve) | `POST …/{name}/update` | `TPMPolicyUpdate` | `tpm.policy.update` | `tpm policy update <name>` |
| Update one branch from signed reference values | `POST …/{name}/update` `{branch, reference_values}` | `TPMPolicyUpdate{branch, reference_values}` | `tpm.policy.update{branch, reference_values}` | `tpm policy update <name> --branch <name> --reference-values <corim>` |
| Revoke the current approval | `POST …/{name}/revoke` | `TPMPolicyRevoke` | `tpm.policy.revoke` | `tpm policy revoke <name>` |
| Verify live PCRs against a policy | `POST …/{name}/verify` | `TPMPolicyVerify` | `tpm.policy.verify` | `tpm policy verify <name>` |
| Delete (refused while assigned) | `DELETE …/{name}` | `TPMPolicyDelete` | `tpm.policy.delete` | `tpm policy delete <name>` |
| Objects using a policy | `GET …/{name}/objects` | `TPMPolicyObjects` | `tpm.policy.objects` | `tpm policy objects <name>` |
| Policy of an object | `GET /api/v1/keys/{id}/tpm-policy` | `TPMObjectPolicy` | `tpm.object.policy` | `key policy <id>` |
| Create a key with a policy | `POST /api/v1/keys` `{…, "tpm_policy": "<name>"}` | `GenerateKeyRequest.tpm_policy` | `xkms.generateKey{tpm_policy}` | `key generate … --tpm-policy <name>` |
| Seal with a policy | `POST /api/v1/seal` `{…, "tpm_policy": "<name>", "password"}` | `SealRequest.tpm_policy` | `xkms.seal{tpm_policy}` | `seal --tpm-policy <name>` |
| Set a tenant's TPM mode | `PUT /api/v1/tenants/{id}/tpm` `{mode}` | `SetTenantTPMMode` | `xkms.setTenantTPMMode` | `tenant tpm-mode <id> none\|shared\|vtpm` |
| vTPM status, start, stop | `GET /api/v1/tenants/{id}/tpm/vtpm`, `POST …/tpm/vtpm/{start,stop}` | `TenantVTPM*` | `xkms.tenantVTPM*` | `tenant vtpm status\|start\|stop <id>` |

- The old `/api/v1/policies/*`, the `Policy*` RPCs, the `policy.*` MCP tools,
  `xkmsctl policy`, `xkey policy` and `refresh` are deleted.
- Permissions: `tpm_policy:{create,get,list,update,revoke,verify,delete,rotate}`,
  scoped to the caller's tenant. `tenants:set_tpm_mode` is system-scope only.
- The SDK exposes the same verbs on `xkms.Client`.

## Offline authorization

An object's binding record carries what its named policy needs to authorize
without the registry, so a node can use a policy-bound object (for example,
unseal at boot) before its database is reachable.

- **Writing.** Creating a bound object fills the record's authority and
  approvals from the resolver (`bindingApprovals`,
  `pkg/tpm2/policy_binding_record.go:204`). Approvals signed by different
  authorities (an object created mid-rotation) and a revoked policy leave both
  out.
- **Refreshing.** Whenever the scope's approvals change, the service rewrites
  the record of every object assigned a named policy (`refreshBindings`,
  `pkg/tpm2/policy/inventory.go:81`, through `RefreshPolicyBinding`,
  `policy_binding_record.go:241`): after re-signing at a new epoch (update,
  revoke, reconcile; `service.go:499`) and after an authority rotation
  (`service.go:931`).
- **Resolving.** `NewStaticPolicyResolver(records...)`
  (`policy_binding_record.go:296`) builds a `PolicyBindingResolver`
  (`pkg/tpm2/authorized_policy.go:309`) from records alone. It refuses an
  approval not signed by the record's authority or not describing the
  record's policy (`ErrPolicyApprovalMismatch`), a malformed or unsigned
  approval (`ErrInvalidPolicyApproval`, `validateApproval`,
  `pkg/tpm2/authorized_policy_session.go:381`), and two different records for
  one policy.
  `Approvals` returns `ErrPolicyRevoked` for a record with none, and
  `ErrPolicyBindingUnknown` (`policy_binding_record.go:30`) for a policy no
  record names. Install it with `SetPolicyBindingResolver`, a method of the
  `TrustedPlatformModule` interface (`pkg/tpm2/tpm.go:205`).
- **Trust.** The record is not trusted. The TPM checks each approval's
  signature against the authority the policy's NV index names
  (`PolicyAuthorizeNV`) and its epoch against the scope's revocation counter
  (`PolicyNV`), so a stale record (an old authority or a revoked epoch)
  authorizes nothing (`TestService_OfflineAuthorization`,
  `pkg/tpm2/policy/service_simulator_test.go`). A tampered signature fails
  `TPM2_VerifySignature` (`TPM_RC_SIGNATURE`), and a record consistently
  re-signed by a foreign authority fails `PolicyAuthorizeNV` (`TPM_RC_VALUE`)
  (`TestStaticPolicyResolver_Refusals`,
  `pkg/tpm2/policy_binding_record_simulator_test.go`).

## Branch update from signed reference values

A platform update changes PCR values, so a policy captured before the update
refuses the updated platform. `Service.UpdateBranch`
(`pkg/tpm2/policy/reference.go:55`) approves one named branch for the values the
updated platform will measure, before it boots, from a CoRIM its reference
value provider signed. Nobody supplies raw PCR values: `ErrPCRValuesSupplied`
(`pkg/tpm2/policy/errors.go:120`) keeps its meaning.

- **Signer.** The CoRIM is verified with `refvalue.VerifySigned`
  (`pkg/attestation/refvalue/refvalue.go:541`) against the service's
  `Config.ReferenceSigner` (`pkg/tpm2/policy/service.go:76`). xkmsd fills it
  from `backends.tpm2.reference_signer` (`pkg/config/config.go:1226`), a pinned
  `public_key` or a `roots` certificate bundle (`Server.referenceSigner`,
  `pkg/server/backend_tpm2.go:200`). With no signer configured every branch
  update is refused with `ErrNoReferenceSigner`
  (`pkg/tpm2/policy/errors.go:132`); a local TPM
  (`pkg/localtpm`) takes it from its `Params.ReferenceSigner`, which
  `LoadReferenceSigner` (`pkg/localtpm/reference_signer.go:51`) reads from
  `tpm-reference-signer.pem` in the data directory; without that file there is
  no signer.
- **Branch.** A branch is updated by name (`Policy.branchIndex`,
  `pkg/tpm2/policy/types.go:296`). Every branch has one: a create names it in
  its spec (`name=current`) or gets `branch-N`, N its position counted from 1;
  a name is 1-64 letters, digits, `.`, `_` or `-` (`ErrInvalidBranchName`,
  `errors.go:141`) and unique within the policy (`ErrDuplicateBranch`,
  `errors.go:145`), both as `*InvalidBranchError` (`errors.go:361`;
  `validateBranches`, `conditions.go:84`). The branch must exist
  (`ErrNoSuchBranch`, `errors.go:136`; `reference.go:64-75`) and carry a pcr
  condition (`ErrNoPCRCondition`, `errors.go:149`; `branchPCRCondition`,
  `reference.go:149`).
- **Unlock.** A policy with branches `current` and `next` lets a platform
  update proceed without a window where nothing unseals: before the update,
  `next` is updated from the new image's CoRIM while `current` still holds for
  the running image, so either image satisfies the policy; after it,
  `current` is updated the same way (`TestService_UpdateBranchFromReferenceValues`,
  `pkg/tpm2/policy/reference_simulator_test.go:158`).
- **Prediction.** `predictPCRs` (`reference.go:179`) reads the branch's live
  PCRs and calls `attestation.PredictPCRs` (`pkg/attestation/predict.go:48`):
  a final value in the CoRIM replaces the PCR and a component digest is
  replayed through the node's boot event log (see
  [attestation-verifier](../attestation-verifier/architecture.md#reference-value-replay)).
  Only the scope on the node's own TPM reads the event log; a vTPM has none,
  so a vTPM branch takes final values only.
- **Uncovered PCRs.** A PCR of the branch the CoRIM does not cover (no final
  value, no component; `coveredPCRs`, `reference.go:395`) keeps its
  previously *approved* value, not its live one: the update never carries
  live drift of a PCR the CoRIM does not describe into the approval. So a
  platform whose uncovered PCR has drifted since the approval still fails to
  unseal after a successful update; a CoRIM that covers that PCR, or a new
  policy, is the remedy. The stored value is carried forward only while the
  branch holds an approval the policy authority signed at the scope's epoch
  and the stored values hash to the PolicyPCR digest it signs
  (`authenticatedValues`, `reference.go:241`). A revoked branch holds no
  approval, and a record changed since its approval no longer matches it:
  either is updated only from a CoRIM that covers every PCR of the branch,
  else the update is refused with `ErrUncoveredPCRUnauthenticated`
  (`errors.go:163`).
- **Unreferenced banks.** A CoRIM that states no digest, for any PCR, in the
  bank the update reads is refused with `ErrPCRBankNotReferenced`
  (`errors.go:171`) before the live values are read (`statesBank`,
  `reference.go:377`). It makes no difference whether the CoRIM states final
  values or components. A CoRIM that states the bank but none of the branch's
  PCRs is refused with `attestation.ErrNoReferencedPCR`. A `sha1` branch is
  never updated today: it is predicted in the SHA-256 bank and also needs SHA-1
  values the CoRIM states (`sha1BankValues`, `reference.go:293`), and
  `refvalue` selects SHA-256, SHA-384 and SHA-512 only. The SHA-1 bank is
  checked first, before the SHA-256 prediction reads the live values or the
  event log, so the error is always `ErrPCRBankNotReferenced`
  (`TestService_UpdateBranchSHA1BankIsCheckedBeforePrediction`).
- **Approval.** The branch's values and digest are replaced and it records a
  `Reference` (`pkg/tpm2/policy/types.go:216`): the CoRIM's id, profile, signer
  and SHA-256 digest. The scope's counter is incremented, and the named
  branch and every branch that holds an approval are re-signed at the new epoch;
  a revoked branch stays revoked (`UpdateBranch`, `reference.go:101-107`).
  There is no live re-capture: every update of a pcr branch needs a signed
  CoRIM, and `UpdatePolicy` (`reference.go:113`) is an alias of `UpdateBranch`.
- **Stored structure.** `UpdateBranch` and `ReapprovePolicy` hold the stored
  policy to the form a create stores before the counter moves
  (`checkStoredPolicy`, `pkg/tpm2/policy/stored.go:55`): its policy reference
  is the one its scope and name give, its branches and conditions pass the
  rules of a create request, and they are the ones the policy was created
  with. A create has the authority sign that definition: the scope, the name,
  the NV index and every branch without its PCR values (`definitionDigest`,
  `stored.go:95`). A record without a valid signature, such as one written
  before definitions were signed, is approved again only for a branch that
  still holds an approval the authority signed at the scope's epoch, which
  covers the branch itself. Once such a policy is revoked it cannot be
  approved again, and its objects need a new policy
  (`TestService_ReapproveOfAPolicyWithoutADefinition`). Any other record is
  refused with
  `*StoredPolicyError` (`errors.go:345`) and nothing changes
  (`TestService_UpdateBranchRequiresTheCreatedForm`,
  `TestService_ReapproveRequiresTheCreatedForm`,
  `TestService_UpdateBranchChecksTheStoredBranch`). Re-signing the scope's
  other policies drops and logs an approval of such a branch instead
  (`signedBranches`, `service.go:389`), and one of a branch that shares its
  name with another or whose PCR values do not give its PCR digest
  (`TestService_ResignDropsBranchesOfOneName`,
  `TestService_ResignDropsABranchWithDamagedValues`), so a revoke completes
  for every policy of the scope.
- **Verify.** `verify` reports each branch by name with its reference
  (`verifyBranch`, `conditions.go:370`), so a branch that does not match the
  running platform but is approved for a registered image says which branch
  and which image.
- **Refusals.** A CoRIM that is unsigned, signed by another key or tampered
  with, or whose values cannot be predicted, is refused with
  `*ReferenceValuesError` (`errors.go:473`), classed as an invalid argument.
  A refused update leaves the approvals at their epoch
  (`TestService_UpdateBranchRefusals`,
  `pkg/tpm2/policy/reference_simulator_test.go:537`).
- **Surface.** `TPMPolicyUpdateRequest` (`pkg/api/transport/types.go:2330`)
  carries the branch name in `branch` with `reference_values`; they come
  together or the request is refused with `ErrTPMPolicyBranchUpdate`
  (`pkg/xkms/errors.go:380`; `TenantTPMPolicies.TPMPolicyUpdate`,
  `pkg/xkms/tenant_tpm_policies.go:111`). gRPC carries `string branch = 5`
  (`pkg/api/grpc/proto/xkmsv1/xkms.proto:4689`, field 3 reserved) and a branch's `name`
  (`xkms.proto:4623`, `4817`). There is no branch index form. The permission
  is `tpm_policy:update`, unchanged. xkmsctl and xkey take
  `tpm policy update <name> --branch <name> --reference-values <corim>`
  (`cmd/xkmsctl/tpm_policy.go:744`, `go-xkey/cmd/xkey/cmd/tpm_policy.go:342`);
  the xKey GUI updates a branch from a CoRIM file in the policy details
  (`TPMPolicyService.UpdateBranch`,
  `go-xkey/pkg/gui/services/tpm_policy_service.go:363`).
- **Consumer.** go-quicbaas consumes this surface by SDK re-export
  (`Security().TPMPolicy()` and the initrd static-resolver re-exports).
  go-trusted-platform reaches it only through go-quicbaas.

## Rejected alternatives

- **PCR values directly in the object's `authPolicy`.** Every PCR change would
  force a re-key.
- **One `PolicyAuthorizeNV` index per tenant.** The object-to-policy binding
  would be enforced only in software, or every update would re-sign every object
  (options B and C in [Authority rotation](#authority-rotation)).
- **A software PCR comparison before unseal** (xKey auto-unseal today). It is
  advisory, not enforced by the TPM.
- **A sidecar container per vTPM.** It needs a container runtime and a second
  supervisor, and puts the state key across a container boundary.
