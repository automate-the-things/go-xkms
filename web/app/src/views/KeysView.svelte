<script lang="ts">
  import { onMount, untrack } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import DataTable from "$components/DataTable.svelte";
  import FingerprintGlyph from "$components/FingerprintGlyph.svelte";
  import KeyDetail from "$components/KeyDetail.svelte";
  import ImportWizard from "$components/keys/ImportWizard.svelte";
  import Modal from "$components/Modal.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import { routerStore, navigateTo } from "$stores/router.svelte.ts";
  import { isKeyOperation, isKeyTab, type KeyOperation, type KeyTab } from "$lib/keyDetailTabs.ts";
  import type { KeyInfo } from "@go-xkms/sdk";

  let keys = $state<KeyInfo[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let selected = $state<KeyInfo | null>(null);
  let showGenerate = $state(false);
  let showImport = $state(false);

  // Generate-dialog form state. key_type is the crypto algorithm per the
  // REST DTO (rsa | ecdsa | ed25519 | symmetric).
  let gKeyId = $state("");
  let gKeyType = $state("ecdsa");
  let gCurve = $state("P-256");
  let gKeySize = $state(2048);
  let gAlgorithm = $state("aes-256-gcm");
  let gExportable = $state(false);
  let gTpmPolicy = $state("platform");
  let gBusy = $state(false);
  let gError = $state<string | null>(null);

  // Named TPM policies beyond the built-in "platform" default, offered in
  // the generate dialog's TPM policy select. Fetched lazily when the dialog
  // opens; a deployment with no TPM policy service configured (or a caller
  // without list permission) simply falls back to "platform" only.
  let tpmPolicyOptions = $state<string[]>([]);

  const columns = [
    { key: "key_id", label: "Key ID" },
    { key: "key_type", label: "Type" },
    { key: "algorithm", label: "Algorithm" },
    { key: "backend", label: "Backend" },
  ];

  // Key lists and generation are per backend: the REST handlers answer 400
  // to either without one, so the view lists every backend's keys and the
  // generate dialog names the backend that holds the new key.
  let backendIds = $state<string[]>([]);
  // Each backend's type: the drawer gates HMAC and the cipher modes on it.
  let backendTypes = $state<Record<string, string>>({});
  let gBackend = $state("");

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const client = getSDKClient();
      const { backends } = await client.backends.list();
      backendIds = backends.map((b) => b.id);
      backendTypes = Object.fromEntries(backends.map((b) => [b.id, b.type]));
      if (!backendIds.includes(gBackend)) gBackend = backendIds[0] ?? "";
      const lists = await Promise.all(backendIds.map((id) => client.keys.list(id)));
      keys = lists.flatMap((resp) => resp.keys);
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function generate(): Promise<void> {
    gBusy = true;
    gError = null;
    try {
      const req = {
        key_id: gKeyId,
        backend: gBackend,
        key_type: gKeyType,
        // The server requires an algorithm: the AES mode for a symmetric
        // key, the key type itself for an asymmetric one.
        algorithm: gKeyType === "symmetric" ? gAlgorithm : gKeyType,
        exportable: gExportable,
        ...(gKeyType === "rsa" ? { key_size: gKeySize } : {}),
        ...(gKeyType === "ecdsa" ? { curve: gCurve } : {}),
        // "platform" is the built-in default the server assumes for an
        // absent tpm_policy, so it is only sent when the operator picked
        // something else.
        ...(gTpmPolicy !== "platform" ? { tpm_policy: gTpmPolicy } : {}),
      };
      await getSDKClient().keys.generate(req);
      showToast("success", `Key "${gKeyId}" generated.`);
      showGenerate = false;
      gKeyId = "";
      gTpmPolicy = "platform";
      await load();
    } catch (e) {
      gError = e instanceof Error ? e.message : String(e);
    } finally {
      gBusy = false;
    }
  }

  /** openGenerate shows the dialog and refreshes its TPM policy options. */
  function openGenerate(): void {
    showGenerate = true;
    void loadTpmPolicyOptions();
  }

  async function loadTpmPolicyOptions(): Promise<void> {
    try {
      const resp = await getSDKClient().tpmPolicies.list();
      tpmPolicyOptions = resp.policies.map((p) => p.name).filter((name) => name !== "platform");
    } catch {
      // TPM policies are an optional capability (TPM2 backend only); a
      // deployment without one simply offers "platform" alone.
      tpmPolicyOptions = [];
    }
  }

  function rowClick(row: Record<string, unknown>): void {
    // A key id is unique only within its backend: the row names both.
    const k = keys.find((x) => x.key_id === row.key_id && x.backend === row.backend);
    if (k) {
      detailTab = undefined;
      detailOp = undefined;
      selected = k;
      detailSeq++;
    }
  }

  // A #/keys/<id>[/<tab>[/<op>]] link opens that key on that section once
  // the list has loaded; the old per-key operation routes arrive here
  // already redirected by the router.
  let detailTab = $state<KeyTab | undefined>(undefined);
  let detailOp = $state<KeyOperation | undefined>(undefined);
  let openedFor = "";
  // Each open (a row click or a key link) remounts the drawer, so it starts
  // on the section that open names even while another drawer is showing.
  let detailSeq = $state(0);

  $effect(() => {
    const p = routerStore.params;
    const want = p.key;
    if (loading || error !== null || want === undefined) return;
    const h = routerStore.hash;
    if (h === openedFor) return;
    openedFor = h;
    const wantBackend = p.backend;
    const matches = keys.filter((x) => x.key_id === want && (wantBackend === undefined || x.backend === wantBackend));
    const k = matches[0];
    // A link that names no single key closes any open drawer: its actions
    // would otherwise run on a key the address no longer names.
    if (k === undefined || matches.length > 1) selected = null;
    if (k === undefined) {
      showToast(
        "error",
        wantBackend === undefined ? `Key "${want}" was not found.` : `Key "${want}" was not found on backend "${wantBackend}".`,
      );
      return;
    }
    if (matches.length > 1) {
      // Opening either one could run an operation on the wrong key.
      showToast(
        "error",
        `Key "${want}" exists on backends ${matches.map((x) => `"${x.backend}"`).join(", ")}: open it from the list.`,
      );
      return;
    }
    detailTab = p.tab !== undefined && isKeyTab(p.tab) ? p.tab : undefined;
    detailOp = p.op !== undefined && isKeyOperation(p.op) ? p.op : undefined;
    selected = k;
    untrack(() => detailSeq++);
  });

  /** closeDetail closes the drawer and leaves a key link for the list. */
  function closeDetail(): void {
    selected = null;
    if (routerStore.params.key !== undefined) navigateTo("/keys");
  }

  // Mount-time load: the view has no reactive inputs, so onMount is both
  // correct and immune to an $effect re-running on unrelated state.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="Keys" subtitle="Cryptographic keys across all backends">
  {#snippet actions()}
    {#if can("keys", "import")}
      <button class="btn btn-sm" onclick={() => (showImport = true)}>Import</button>
    {/if}
    {#if can("keys", "create")}
      <button class="btn btn-primary btn-sm" onclick={openGenerate}>
        + Generate
      </button>
    {/if}
  {/snippet}
</PageHeader>

{#if loading}
  <div class="flex justify-center py-12"><span class="loading loading-spinner loading-lg"></span></div>
{:else if error}
  <Alert kind="error"><span>{error}</span></Alert>
{:else}
  <div class="cursor-pointer">
    <DataTable
      {columns}
      rows={keys.map((k) => ({ ...k }))}
      emptyMessage="No keys yet. Generate one to get started."
      onRowClick={rowClick}
      caption="Cryptographic keys"
      leadColumn="key_id"
    >
      {#snippet lead(row: Record<string, unknown>)}
        <FingerprintGlyph fingerprint={String(row.key_id ?? "")} size={16} decorative />{" "}
      {/snippet}
    </DataTable>
  </div>
{/if}

{#if showGenerate}
  <Modal open={showGenerate} onClose={() => (showGenerate = false)} labelledby="generate-key-title">
      <h3 id="generate-key-title" class="text-lg font-semibold mb-4">Generate key</h3>
      {#if gError}<Alert kind="error" class="mb-3"><span>{gError}</span></Alert>{/if}
      <div class="space-y-3">
        <label class="form-control">
          <span class="label-text">Key ID</span>
          <input class="input input-bordered" bind:value={gKeyId} placeholder="my-key" />
        </label>
        <label class="form-control">
          <span class="label-text">Backend</span>
          <select class="select select-bordered" bind:value={gBackend}>
            {#each backendIds as id (id)}<option value={id}>{id}</option>{/each}
          </select>
        </label>
        <label class="form-control">
          <span class="label-text">Key type</span>
          <select class="select select-bordered" bind:value={gKeyType}>
            <option value="ecdsa">ecdsa</option>
            <option value="rsa">rsa</option>
            <option value="ed25519">ed25519</option>
            <option value="symmetric">symmetric</option>
          </select>
        </label>
        {#if gKeyType === "ecdsa"}
          <label class="form-control">
            <span class="label-text">Curve</span>
            <select class="select select-bordered" bind:value={gCurve}>
              <option>P-256</option>
              <option>P-384</option>
              <option>P-521</option>
            </select>
          </label>
        {:else if gKeyType === "rsa"}
          <label class="form-control">
            <span class="label-text">Key size</span>
            <input type="number" class="input input-bordered" bind:value={gKeySize} />
          </label>
        {:else if gKeyType === "symmetric"}
          <label class="form-control">
            <span class="label-text">Algorithm</span>
            <select class="select select-bordered" bind:value={gAlgorithm}>
              <option>aes-256-gcm</option>
              <option>aes-192-gcm</option>
              <option>aes-128-gcm</option>
            </select>
          </label>
        {/if}
        <label class="form-control">
          <span class="label-text">TPM policy</span>
          <select class="select select-bordered" bind:value={gTpmPolicy}>
            <option value="platform">platform</option>
            {#each tpmPolicyOptions as p (p)}<option value={p}>{p}</option>{/each}
          </select>
        </label>
        <label class="label cursor-pointer justify-start gap-2">
          <input type="checkbox" class="checkbox" bind:checked={gExportable} />
          <span class="label-text">Exportable</span>
        </label>
      </div>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (showGenerate = false)} disabled={gBusy}>Cancel</button>
        <button class="btn btn-primary" onclick={generate} disabled={gBusy || gKeyId === "" || gBackend === ""}>
          {#if gBusy}<span class="loading loading-spinner loading-xs"></span>{/if}
          Generate
        </button>
      </div>
  </Modal>
{/if}

{#if showImport}
  <ImportWizard
    onClose={() => (showImport = false)}
    onImported={() => void load()}
  />
{/if}

{#if selected}
  {#key detailSeq}
    <KeyDetail
      keyInfo={selected}
      allKeys={keys}
      backendType={backendTypes[selected.backend]}
      initialTab={detailTab}
      initialOp={detailOp}
      onClose={closeDetail}
      onChanged={() => {
        closeDetail();
        void load();
      }}
    />
  {/key}
{/if}
