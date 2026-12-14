<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import Modal from "$components/Modal.svelte";
  import Alert from "$components/Alert.svelte";
  import StatusBadge from "$components/StatusBadge.svelte";
  import IndexPicker from "$components/IndexPicker.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { can } from "$stores/session.svelte.ts";
  import {
    BANKS,
    LOCALITIES,
    PCR_INDICES,
    describeBranch,
    draftError,
    draftToBranch,
    newBranchDraft,
    toggleIndex,
    type BranchDraft,
  } from "$lib/tpmPolicy.ts";
  import { pcrBranch, type TPMPolicy, type TPMPolicyVerifyResponse } from "@go-xkms/sdk";

  type GatedAction = "get" | "create" | "delete" | "update" | "revoke" | "verify" | "rotate";
  const GATED_ACTIONS: GatedAction[] = ["get", "create", "delete", "update", "revoke", "verify", "rotate"];
  const ACTION_PHRASE: Record<GatedAction, string> = {
    get: "open TPM policies",
    create: "create TPM policies",
    delete: "delete TPM policies",
    update: "change TPM policies",
    revoke: "revoke TPM policies",
    verify: "verify TPM policies",
    rotate: "rotate the policy authority",
  };

  /** allowed reports whether the signed-in role holds tpm_policy:<action>. */
  function allowed(action: GatedAction): boolean {
    return can("tpm_policy", action);
  }

  function denyReason(action: GatedAction): string {
    return `Your role cannot ${ACTION_PHRASE[action]}. Ask an administrator for the tpm_policy:${action} permission.`;
  }

  /** gate returns the attributes that disable a control the role lacks and name the reason. */
  function gate(action: GatedAction): Record<string, string | boolean> {
    if (allowed(action)) return {};
    return { disabled: true, title: denyReason(action), "aria-describedby": `tpm-deny-${action}` };
  }

  let policies = $state<TPMPolicy[]>([]);
  // A policy's bound-object count; null when its lookup failed (unknown).
  let objectCounts = $state<Record<string, number | null>>({});
  let error = $state<string | null>(null);
  let loading = $state(true);
  let busy = $state(false);

  // The create dialog: simple mode builds one pcr branch from cBank and
  // cPCRs; advanced mode sends every draft in cBranches as a branch.
  let showCreate = $state(false);
  let cName = $state("");
  let cDescription = $state("");
  let cAdvanced = $state(false);
  let cBank = $state("sha256");
  let cPCRs = $state<number[]>([0, 7]);
  let cBranches = $state<BranchDraft[]>([newBranchDraft()]);
  let cAutoUnseal = $state(false);
  let cErr = $state<string | null>(null);

  const cInvalid = $derived(
    cName === "" ||
      (cAdvanced ? cBranches.length === 0 || cBranches.some((b) => draftError(b) !== null) : cPCRs.length === 0),
  );

  let verifyResult = $state<TPMPolicyVerifyResponse | null>(null);

  let describeName = $state<string | null>(null);
  let describeText = $state("");
  let describeBusy = $state(false);
  let describeErr = $state<string | null>(null);

  let detailName = $state<string | null>(null);
  let detailPolicy = $state<TPMPolicy | null>(null);
  let detailObjects = $state<string[]>([]);
  let detailLoading = $state(false);
  let detailErr = $state<string | null>(null);
  let detailGen = 0;

  let deleteName = $state<string | null>(null);
  let deleteTyped = $state("");
  let deleteBusy = $state(false);
  let deleteErr = $state<string | null>(null);

  // The bind dialog: generates a new TPM2 key bound to bindName.
  let bindName = $state<string | null>(null);
  let bKeyId = $state("");
  let bKeyType = $state<"ecdsa" | "rsa">("ecdsa");
  let bBusy = $state(false);
  let bErr = $state<string | null>(null);

  const BIND_DENY =
    "Your role cannot create keys. Ask an administrator for the keys:create permission to bind keys to a policy.";

  /** bindGate disables the bind control when the role lacks keys:create. */
  function bindGate(): Record<string, string | boolean> {
    if (can("keys", "create")) return {};
    return { disabled: true, title: BIND_DENY, "aria-describedby": "tpm-deny-bind" };
  }

  let showRotateConfirm = $state(false);
  let rotateBusy = $state(false);

  // The policy list whose bound-object counts were last requested.
  let countedList: TPMPolicy[] | null = null;

  /** loadCounts fetches each listed policy's bound-object count. */
  async function loadCounts(list: TPMPolicy[]): Promise<void> {
    const counts: Record<string, number | null> = {};
    await Promise.all(
      list.map(async (p) => {
        try {
          const objs = await getSDKClient().tpmPolicies.objects(p.name);
          counts[p.name] = objs.objects.length;
        } catch {
          // Object counting is advisory; a failed lookup leaves it unknown
          // rather than blocking the whole list from rendering.
          counts[p.name] = null;
        }
      }),
    );
    if (countedList === list) objectCounts = counts;
  }

  // Counts follow the list and the session: a session that grants
  // tpm_policy:get after the list loaded still fetches them.
  $effect(() => {
    const list = policies;
    if (loading || !allowed("get") || list === countedList) return;
    countedList = list;
    void loadCounts(list);
  });

  /** load fetches the policy list; the effect above fetches its bound-object counts. */
  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const resp = await getSDKClient().tpmPolicies.list();
      objectCounts = {};
      policies = resp.policies;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  function resetCreate(): void {
    cName = "";
    cDescription = "";
    cAdvanced = false;
    cBank = "sha256";
    cPCRs = [0, 7];
    cBranches = [newBranchDraft()];
    cAutoUnseal = false;
  }

  /** updateBranch replaces the draft at index i with change applied. */
  function updateBranch(i: number, change: Partial<BranchDraft>): void {
    cBranches = cBranches.map((b, j) => (j === i ? { ...b, ...change } : b));
  }

  function openCreate(): void {
    if (!allowed("create")) return;
    showCreate = true;
  }

  function openRotate(): void {
    if (!allowed("rotate")) return;
    showRotateConfirm = true;
  }

  async function create(): Promise<void> {
    if (!allowed("create")) return;
    busy = true;
    cErr = null;
    try {
      await getSDKClient().tpmPolicies.create({
        name: cName,
        description: cDescription,
        branches: cAdvanced ? cBranches.map(draftToBranch) : [pcrBranch(cBank, cPCRs)],
        auto_unseal: cAutoUnseal,
      });
      showToast("success", `Policy "${cName}" created.`);
      showCreate = false;
      resetCreate();
      await load();
    } catch (e) {
      cErr = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  function openDescribe(p: TPMPolicy): void {
    if (!allowed("update")) return;
    describeName = p.name;
    describeText = p.description ?? "";
    describeErr = null;
  }

  async function saveDescription(): Promise<void> {
    if (!allowed("update")) return;
    if (describeName === null) return;
    describeBusy = true;
    describeErr = null;
    try {
      await getSDKClient().tpmPolicies.setDescription(describeName, describeText);
      showToast("success", `Description of "${describeName}" saved.`);
      describeName = null;
      await load();
    } catch (e) {
      describeErr = e instanceof Error ? e.message : String(e);
    } finally {
      describeBusy = false;
    }
  }

  async function verify(name: string): Promise<void> {
    if (!allowed("verify")) return;
    try {
      verifyResult = await getSDKClient().tpmPolicies.verify(name);
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }

  async function revoke(name: string): Promise<void> {
    if (!allowed("revoke")) return;
    try {
      await getSDKClient().tpmPolicies.revoke(name);
      showToast("success", `TPM policy "${name}" revoked.`);
      await load();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }

  /** hasPCRCondition reports whether any branch of p has a pcr condition. */
  function hasPCRCondition(p: TPMPolicy): boolean {
    return (p.branches ?? []).some((b) => (b.conditions ?? []).some((c) => c.type === "pcr"));
  }

  /** reapprove approves a policy with no PCR condition again (no branch, no CoRIM). */
  async function reapprove(name: string): Promise<void> {
    if (!allowed("update")) return;
    try {
      await getSDKClient().tpmPolicies.update(name);
      showToast("success", `TPM policy "${name}" re-approved.`);
      await load();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }

  async function toggleAutoUnseal(p: TPMPolicy): Promise<void> {
    if (!allowed("update")) return;
    try {
      await getSDKClient().tpmPolicies.setAutoUnseal(p.name, !p.auto_unseal);
      showToast("success", `Auto-unseal ${p.auto_unseal ? "disabled" : "enabled"} for "${p.name}".`);
      await load();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    }
  }

  /** openDetail loads one policy and the objects bound to it. */
  async function openDetail(name: string): Promise<void> {
    if (!allowed("get")) return;
    const gen = ++detailGen;
    detailName = name;
    detailPolicy = null;
    detailObjects = [];
    detailErr = null;
    detailLoading = true;
    try {
      const [p, objs] = await Promise.all([
        getSDKClient().tpmPolicies.get(name),
        getSDKClient().tpmPolicies.objects(name),
      ]);
      if (gen !== detailGen) return;
      detailPolicy = p;
      detailObjects = objs.objects;
    } catch (e) {
      if (gen !== detailGen) return;
      detailErr = e instanceof Error ? e.message : String(e);
    } finally {
      if (gen === detailGen) detailLoading = false;
    }
  }

  /** closeDetail closes the policy dialog and discards its in-flight request. */
  function closeDetail(): void {
    detailGen++;
    detailName = null;
  }

  function openDelete(name: string): void {
    if (!allowed("delete")) return;
    deleteName = name;
    deleteTyped = "";
    deleteErr = null;
  }

  async function confirmDelete(): Promise<void> {
    if (!allowed("delete") || deleteName === null || deleteTyped !== deleteName) return;
    const name = deleteName;
    deleteBusy = true;
    deleteErr = null;
    try {
      await getSDKClient().tpmPolicies.delete(name);
      showToast("success", `Policy "${name}" deleted.`);
      deleteName = null;
      await load();
    } catch (e) {
      // A policy still bound to objects is refused with 409 and the message lists them.
      deleteErr = e instanceof Error ? e.message : String(e);
    } finally {
      deleteBusy = false;
    }
  }

  function openBind(name: string): void {
    if (!can("keys", "create")) return;
    bindName = name;
    bKeyId = "";
    bKeyType = "ecdsa";
    bErr = null;
  }

  /** bind generates a new TPM2 key bound to the policy, then refreshes its bound objects. */
  async function bind(): Promise<void> {
    if (!can("keys", "create") || bindName === null || bKeyId === "") return;
    const name = bindName;
    const keyId = bKeyId;
    bBusy = true;
    bErr = null;
    try {
      await getSDKClient().keys.generate({
        key_id: keyId,
        backend: "tpm2",
        key_type: bKeyType,
        algorithm: bKeyType,
        ...(bKeyType === "rsa" ? { key_size: 2048 } : { curve: "P-256" }),
        tpm_policy: name,
      });
      showToast("success", `Key "${keyId}" bound to policy "${name}".`);
      bindName = null;
      await load();
    } catch (e) {
      bErr = e instanceof Error ? e.message : String(e);
    } finally {
      bBusy = false;
    }
  }

  async function confirmRotate(): Promise<void> {
    if (!allowed("rotate")) return;
    rotateBusy = true;
    try {
      const resp = await getSDKClient().tpmPolicies.rotateAuthority();
      showToast(
        "success",
        `Policy authority rotated to generation ${resp.generation} (${resp.authority_name}).`,
      );
      showRotateConfirm = false;
      await load();
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    } finally {
      rotateBusy = false;
    }
  }

  // Mount-time load: the view has no reactive inputs, so onMount is both
  // correct and immune to an $effect re-running on unrelated state.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="TPM policies" subtitle="Policies of PCR, password and locality conditions that keys and sealed objects are bound to">
  {#snippet actions()}
    <button class="btn btn-sm" {...gate("rotate")} onclick={openRotate}>Rotate authority</button>
    <button class="btn btn-primary btn-sm" {...gate("create")} onclick={openCreate}>Create policy</button>
  {/snippet}
</PageHeader>

<div class="sr-only">
  {#each GATED_ACTIONS as a (a)}
    {#if !allowed(a)}<span id={`tpm-deny-${a}`}>{denyReason(a)}</span>{/if}
  {/each}
  {#if !can("keys", "create")}<span id="tpm-deny-bind">{BIND_DENY}</span>{/if}
</div>

{#if loading}
  <div role="status" aria-label="Loading TPM policies" class="flex flex-col items-center gap-2 py-12">
    <span class="loading loading-spinner loading-lg motion-reduce:animate-none" aria-hidden="true"></span>
    <span class="text-sm text-base-content/80">Loading TPM policies…</span>
  </div>
{:else if error}
  <Alert kind="error">
    <div class="flex-1">
      <p class="font-semibold">Could not load TPM policies.</p>
      <p class="text-sm"><span>{error}</span></p>
      <p class="text-sm">Check that the server has a TPM and that you are still signed in, then try again.</p>
    </div>
    <button class="btn btn-sm" onclick={load}>Try again</button>
  </Alert>
{:else if policies.length === 0}
  <div class="rounded-box border border-base-300 p-8 text-center">
    <p class="font-semibold">No TPM policies yet.</p>
    <p class="text-sm text-base-content/80 mt-1">
      Create a policy to bind keys and sealed objects to PCR, password or locality conditions.
    </p>
    <button class="btn btn-primary btn-sm mt-4" {...gate("create")} onclick={openCreate}>Create policy</button>
  </div>
{:else}
  <div class="overflow-x-auto">
    <table class="table table-sm">
      <caption class="sr-only">TPM policies</caption>
      <thead>
        <tr>
          <th scope="col">Name</th>
          <th scope="col">State</th>
          <th scope="col">Conditions</th>
          <th scope="col">Description</th>
          <th scope="col">Auto-unseal</th>
          <th scope="col">Bound objects</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each policies as p (p.name)}
          <tr>
            <td>
              <button
                class="link link-hover font-medium focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2"
                aria-label={`Open ${p.name}`}
                {...gate("get")}
                onclick={() => openDetail(p.name)}
              >
                {p.name}
              </button>
            </td>
            <td><StatusBadge label={p.approved ? "Approved" : "Revoked"} ok={p.approved} /></td>
            <td class="text-sm">
              {#each p.branches as b, i (i)}
                <div>{#if i > 0}<span class="text-base-content/80">or </span>{/if}{describeBranch(b)}</div>
              {/each}
            </td>
            <td>
              <span class="text-sm">{p.description ?? ""}</span>
              <button
                class="btn btn-ghost btn-xs"
                aria-label={`Edit description of ${p.name}`}
                {...gate("update")}
                onclick={() => openDescribe(p)}
              >
                Edit
              </button>
            </td>
            <td>
              <button
                class="btn btn-ghost btn-xs"
                aria-label={`Toggle auto-unseal for ${p.name}`}
                {...gate("update")}
                onclick={() => toggleAutoUnseal(p)}
              >
                {p.auto_unseal ? "On" : "Off"}
              </button>
            </td>
            <td>
              <button
                class="btn btn-ghost btn-xs"
                aria-label={`Objects bound to ${p.name}`}
                {...gate("get")}
                onclick={() => openDetail(p.name)}
              >
                {allowed("get") ? (objectCounts[p.name] === null ? "?" : (objectCounts[p.name] ?? 0)) : "–"}
              </button>
            </td>
            <td class="text-right whitespace-nowrap">
              <button class="btn btn-ghost btn-xs" aria-label={`Verify ${p.name}`} {...gate("verify")} onclick={() => verify(p.name)}>Verify</button>
              <button class="btn btn-ghost btn-xs" aria-label={`Bind a key to ${p.name}`} {...bindGate()} onclick={() => openBind(p.name)}>Bind key</button>
              <button class="btn btn-ghost btn-xs" aria-label={`Revoke ${p.name}`} {...gate("revoke")} onclick={() => revoke(p.name)}>Revoke</button>
              {#if !hasPCRCondition(p)}
                <button class="btn btn-ghost btn-xs" aria-label={`Re-approve ${p.name}`} {...gate("update")} onclick={() => reapprove(p.name)}>Re-approve</button>
              {/if}
              <button class="btn btn-ghost btn-xs text-wax-text" aria-label={`Delete ${p.name}`} {...gate("delete")} onclick={() => openDelete(p.name)}>Delete</button>
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{/if}

{#if showCreate}
  <Modal open={showCreate} onClose={() => (showCreate = false)} labelledby="create-tpm-policy-title">
      <h3 id="create-tpm-policy-title" class="text-lg font-semibold mb-4">Create policy</h3>
      {#if cErr}
        <Alert kind="error" class="mb-3">
          <div>
            <p class="font-semibold">Could not create the policy.</p>
            <p class="text-sm"><span>{cErr}</span></p>
            <p class="text-sm">Check the name and conditions, then select Create policy again.</p>
          </div>
        </Alert>
      {/if}
      <div class="space-y-3">
        <input class="input input-bordered w-full" aria-label="Name" placeholder="Name" bind:value={cName} />
        <input
          class="input input-bordered w-full"
          aria-label="Description"
          placeholder="Description"
          bind:value={cDescription}
        />
        <div role="tablist" class="tabs tabs-boxed">
          <button role="tab" class="tab" class:tab-active={!cAdvanced} aria-selected={!cAdvanced} onclick={() => (cAdvanced = false)}>
            Simple
          </button>
          <button role="tab" class="tab" class:tab-active={cAdvanced} aria-selected={cAdvanced} onclick={() => (cAdvanced = true)}>
            Advanced
          </button>
        </div>
        {#if !cAdvanced}
          <p class="text-sm text-base-content/70">Approves the live values of the selected PCRs.</p>
          <select class="select select-bordered w-full" aria-label="Bank" bind:value={cBank}>
            {#each BANKS as b (b)}<option value={b}>{b}</option>{/each}
          </select>
          <IndexPicker legend="PCRs" label="PCR" indices={PCR_INDICES} selected={cPCRs} onToggle={(i) => (cPCRs = toggleIndex(cPCRs, i))} />
        {:else}
          <p class="text-sm text-base-content/70">
            An object is usable when any branch holds; a branch holds when all of its conditions do.
          </p>
          {#each cBranches as b, i (i)}
            <fieldset class="border border-base-300 rounded p-3 space-y-2">
              <legend class="font-semibold text-sm px-1">Branch {i + 1}</legend>
              <label class="label cursor-pointer justify-start gap-2">
                <input
                  type="checkbox"
                  class="checkbox checkbox-sm"
                  aria-label={`Branch ${i + 1} PCR condition`}
                  checked={b.pcr}
                  onchange={() => updateBranch(i, { pcr: !b.pcr })}
                />
                <span class="label-text">PCR values</span>
              </label>
              {#if b.pcr}
                <select
                  class="select select-bordered select-sm w-full"
                  aria-label={`Branch ${i + 1} bank`}
                  value={b.bank}
                  onchange={(e) => updateBranch(i, { bank: e.currentTarget.value })}
                >
                  {#each BANKS as bank (bank)}<option value={bank}>{bank}</option>{/each}
                </select>
                <IndexPicker
                  legend="PCRs"
                  label={`Branch ${i + 1} PCR`}
                  indices={PCR_INDICES}
                  selected={b.pcrs}
                  onToggle={(pcr) => updateBranch(i, { pcrs: toggleIndex(b.pcrs, pcr) })}
                />
              {/if}
              <label class="label cursor-pointer justify-start gap-2">
                <input
                  type="checkbox"
                  class="checkbox checkbox-sm"
                  aria-label={`Branch ${i + 1} password condition`}
                  checked={b.authValue}
                  onchange={() => updateBranch(i, { authValue: !b.authValue })}
                />
                <span class="label-text">Object password</span>
              </label>
              <label class="label cursor-pointer justify-start gap-2">
                <input
                  type="checkbox"
                  class="checkbox checkbox-sm"
                  aria-label={`Branch ${i + 1} locality condition`}
                  checked={b.locality}
                  onchange={() => updateBranch(i, { locality: !b.locality })}
                />
                <span class="label-text">TPM locality</span>
              </label>
              {#if b.locality}
                <IndexPicker
                  legend="Localities"
                  label={`Branch ${i + 1} locality`}
                  indices={LOCALITIES}
                  selected={b.localities}
                  columns={5}
                  onToggle={(l) => updateBranch(i, { localities: toggleIndex(b.localities, l) })}
                />
              {/if}
              {#if draftError(b)}<p class="text-xs text-wax-text">{draftError(b)}</p>{/if}
              {#if cBranches.length > 1}
                <button
                  class="btn btn-ghost btn-xs text-wax-text"
                  aria-label={`Remove branch ${i + 1}`}
                  onclick={() => (cBranches = cBranches.filter((_, j) => j !== i))}
                >
                  Remove branch
                </button>
              {/if}
            </fieldset>
          {/each}
          <button class="btn btn-sm" onclick={() => (cBranches = [...cBranches, newBranchDraft()])}>Add branch</button>
        {/if}
        <label class="label cursor-pointer justify-start gap-2">
          <input type="checkbox" class="checkbox" bind:checked={cAutoUnseal} />
          <span class="label-text">Auto-unseal</span>
        </label>
      </div>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (showCreate = false)} disabled={busy}>Cancel</button>
        {#if busy}<span role="status" class="self-center text-sm text-base-content/80">Creating…</span>{/if}
        <button class="btn btn-primary" aria-label="Create policy" onclick={create} disabled={busy || cInvalid}>
          {#if busy}<span class="loading loading-spinner loading-xs motion-reduce:animate-none" aria-hidden="true"></span>{/if}
          Create policy
        </button>
      </div>
  </Modal>
{/if}

{#if describeName !== null}
  <Modal open={describeName !== null} onClose={() => (describeName = null)} labelledby="describe-policy-title">
      <h3 id="describe-policy-title" class="text-lg font-semibold mb-4">Description of "{describeName}"</h3>
      {#if describeErr}<Alert kind="error" class="mb-3"><span>{describeErr}</span></Alert>{/if}
      <textarea
        class="textarea textarea-bordered w-full"
        aria-label="Policy description"
        rows="3"
        bind:value={describeText}
      ></textarea>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (describeName = null)} disabled={describeBusy}>Cancel</button>
        <button class="btn btn-primary" onclick={saveDescription} disabled={describeBusy}>
          {#if describeBusy}<span class="loading loading-spinner loading-xs"></span>{/if}
          Save
        </button>
      </div>
  </Modal>
{/if}

{#if verifyResult}
  <Modal open={verifyResult !== null} onClose={() => (verifyResult = null)} labelledby="verify-result-title">
      <h3 id="verify-result-title" class="text-lg font-semibold mb-4">Verify "{verifyResult.name}"</h3>
      <div class="space-y-2">
        <StatusBadge label={verifyResult.match ? "PCRs match" : "PCRs mismatched"} ok={verifyResult.match} />
        <StatusBadge label={verifyResult.approved ? "approved" : "revoked"} ok={verifyResult.approved} />
        <ul class="space-y-1">
          {#each verifyResult.branches as b, i (i)}
            <li class="text-sm">
              Branch {i + 1}:
              {b.match ? "PCRs match" : `PCRs ${(b.mismatched ?? []).join(", ")} changed`},
              {b.approved ? "approved" : "not approved"}
            </li>
          {/each}
        </ul>
      </div>
      <div class="modal-action">
        <button class="btn btn-primary" onclick={() => (verifyResult = null)}>Close</button>
      </div>
  </Modal>
{/if}

{#if detailName !== null}
  <Modal open={detailName !== null} onClose={closeDetail} labelledby="policy-detail-title">
      <h3 id="policy-detail-title" class="text-lg font-semibold mb-4">TPM policy "{detailName}"</h3>
      {#if detailLoading}
        <div role="status" aria-label={`Loading policy ${detailName}`} class="flex justify-center py-6">
          <span class="loading loading-spinner motion-reduce:animate-none" aria-hidden="true"></span>
        </div>
      {:else if detailErr}
        <Alert kind="error">
          <div>
            <p class="font-semibold">Could not load policy "{detailName}".</p>
            <p class="text-sm"><span>{detailErr}</span></p>
            <p class="text-sm">Refresh the list; the policy may have been deleted.</p>
          </div>
        </Alert>
      {:else if detailPolicy}
        <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 text-sm">
          <dt class="font-medium">State</dt>
          <dd><StatusBadge label={detailPolicy.approved ? "Approved" : "Revoked"} ok={detailPolicy.approved} /></dd>
          <dt class="font-medium">Description</dt>
          <dd>{detailPolicy.description || "No description"}</dd>
          <dt class="font-medium">Binds to</dt>
          <dd>
            {#each detailPolicy.branches as b, i (i)}
              <div>{#if i > 0}<span class="text-base-content/80">or </span>{/if}{describeBranch(b)}</div>
            {/each}
          </dd>
          <dt class="font-medium">Auto-unseal</dt>
          <dd>{detailPolicy.auto_unseal ? "Auto-unseal on" : "Auto-unseal off"}</dd>
        </dl>
        <h4 class="font-semibold mt-4 mb-2">Used by</h4>
        {#if detailObjects.length === 0}
          <p class="text-sm text-base-content/80">
            No keys or sealed objects use this policy yet.
          </p>
        {:else}
          <ul class="list-disc list-inside space-y-1">
            {#each detailObjects as o (o)}<li class="font-mono text-sm">{o}</li>{/each}
          </ul>
        {/if}
      {/if}
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={closeDetail}>Close</button>
      </div>
  </Modal>
{/if}

{#if deleteName !== null}
  <Modal
    open={deleteName !== null}
    onClose={() => {
      if (!deleteBusy) deleteName = null;
    }}
    labelledby="delete-policy-title">
      <h3 id="delete-policy-title" class="text-lg font-semibold mb-4">Delete policy "{deleteName}"?</h3>
      {#if deleteErr}
        <Alert kind="error" class="mb-3">
          <div>
            <p class="font-semibold">Could not delete policy "{deleteName}".</p>
            <p class="text-sm"><span>{deleteErr}</span></p>
            <p class="text-sm">Unbind the keys and sealed objects that use it, then delete it again.</p>
          </div>
        </Alert>
      {/if}
      <p class="text-sm text-base-content/80 mb-3">
        Deleting a policy cannot be undone. Keys and sealed objects bound to it must be unbound first.
      </p>
      <label class="form-control w-full">
        <span class="label-text mb-1">Type {deleteName} to confirm</span>
        <input
          class="input input-bordered w-full"
          aria-label={`Type ${deleteName} to confirm`}
          autocomplete="off"
          spellcheck="false"
          bind:value={deleteTyped}
        />
      </label>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (deleteName = null)} disabled={deleteBusy}>Cancel</button>
        {#if deleteBusy}<span role="status" class="self-center text-sm text-base-content/80">Deleting…</span>{/if}
        <button
          class="btn btn-error"
          aria-label="Delete policy"
          onclick={confirmDelete}
          disabled={deleteBusy || deleteTyped !== deleteName}
        >
          {#if deleteBusy}<span class="loading loading-spinner loading-xs motion-reduce:animate-none" aria-hidden="true"></span>{/if}
          Delete policy
        </button>
      </div>
  </Modal>
{/if}

{#if bindName !== null}
  <Modal
    open={bindName !== null}
    onClose={() => {
      if (!bBusy) bindName = null;
    }}
    labelledby="bind-policy-title">
      <h3 id="bind-policy-title" class="text-lg font-semibold mb-4">Bind a key to "{bindName}"</h3>
      {#if bErr}
        <Alert kind="error" class="mb-3">
          <div>
            <p class="font-semibold">Could not bind a key to "{bindName}".</p>
            <p class="text-sm"><span>{bErr}</span></p>
            <p class="text-sm">Check the key ID is unused and the policy is approved, then select Bind key again.</p>
          </div>
        </Alert>
      {/if}
      <p class="text-sm text-base-content/80 mb-3">
        Generates a new TPM key that can be used only while this policy holds.
      </p>
      <div class="space-y-3">
        <input class="input input-bordered w-full" aria-label="Key ID" placeholder="Key ID" bind:value={bKeyId} />
        <select class="select select-bordered w-full" aria-label="Key type" bind:value={bKeyType}>
          <option value="ecdsa">ECDSA P-256</option>
          <option value="rsa">RSA 2048</option>
        </select>
      </div>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (bindName = null)} disabled={bBusy}>Cancel</button>
        {#if bBusy}<span role="status" class="self-center text-sm text-base-content/80">Binding…</span>{/if}
        <button class="btn btn-primary" aria-label="Bind key" onclick={bind} disabled={bBusy || bKeyId === ""}>
          {#if bBusy}<span class="loading loading-spinner loading-xs motion-reduce:animate-none" aria-hidden="true"></span>{/if}
          Bind key
        </button>
      </div>
  </Modal>
{/if}

{#if showRotateConfirm}
  <Modal open={showRotateConfirm} onClose={() => (showRotateConfirm = false)} labelledby="rotate-authority-title">
      <h3 id="rotate-authority-title" class="text-lg font-semibold mb-4">Rotate policy authority?</h3>
      <p class="text-sm text-base-content/70">
        Every existing policy approval is invalidated. Approved policies must be re-approved
        (updated from a signed CoRIM with xkmsctl tpm policy update) before their objects can be
        used again.
      </p>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (showRotateConfirm = false)} disabled={rotateBusy}>
          Cancel
        </button>
        <button class="btn btn-error" onclick={confirmRotate} disabled={rotateBusy}>
          {#if rotateBusy}<span class="loading loading-spinner loading-xs"></span>{/if}
          Rotate
        </button>
      </div>
  </Modal>
{/if}
