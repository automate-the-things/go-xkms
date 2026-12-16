<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import StatusBadge from "$components/StatusBadge.svelte";
  import Modal from "$components/Modal.svelte";
  import Alert from "$components/Alert.svelte";
  import GatedButton from "$components/GatedButton.svelte";
  import TypedConfirm from "$components/TypedConfirm.svelte";
  import { can } from "$stores/session.svelte.ts";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import type { SealStoreStatusResponse } from "@go-xkms/sdk";

  let status = $state<SealStoreStatusResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let busy = $state(false);
  let showPut = $state(false);

  let pName = $state("");
  let pValue = $state("");
  let pErr = $state<string | null>(null);
  // A textarea keeps multiline values such as PEM keys; it is masked until shown.
  let pMasked = $state(true);

  function toB64(s: string): string {
    return btoa(unescape(encodeURIComponent(s)));
  }

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      status = await getSDKClient().platform.status();
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function put(): Promise<void> {
    busy = true;
    pErr = null;
    try {
      await getSDKClient().platform.putSecret(pName, { name: pName, secret: toB64(pValue) });
      showToast("success", `Secret "${pName}" stored.`);
      showPut = false;
      pName = ""; pValue = "";
      await load();
    } catch (e) {
      pErr = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  const canStore = $derived(can("keys", "create"));
  const canReveal = $derived(can("keys", "get"));
  const canReseal = $derived(can("keys", "update"));
  const canDelete = $derived(can("keys", "delete"));

  async function reseal(name: string): Promise<void> {
    try {
      await getSDKClient().platform.resealSecret(name);
      showToast("success", `Secret "${name}" resealed.`);
    } catch (e) {
      showToast("error", `Could not reseal "${name}": ${e instanceof Error ? e.message : String(e)}`);
    }
  }

  // Delete asks for the secret's name before any SDK call.
  let pendingDelete = $state<string | null>(null);
  let delErr = $state<string | null>(null);

  async function confirmDelete(): Promise<void> {
    if (pendingDelete === null) return;
    const name = pendingDelete;
    busy = true;
    delErr = null;
    try {
      await getSDKClient().platform.deleteSecret(name);
      showToast("success", `Secret "${name}" deleted.`);
      pendingDelete = null;
      await load();
    } catch (e) {
      delErr = `Could not delete the secret: ${e instanceof Error ? e.message : String(e)}. Check the platform store is unsealed and try again.`;
    } finally {
      busy = false;
    }
  }

  // Values stay hidden until revealed one secret at a time; they live only in
  // component state, never in the URL, title or console.
  // A Map keeps names such as "constructor" apart from object prototype keys.
  let revealed = $state(new Map<string, string>());
  let revealErr = $state<string | null>(null);

  function fromB64(s: string): string {
    return decodeURIComponent(escape(atob(s)));
  }

  async function toggleReveal(name: string): Promise<void> {
    revealErr = null;
    if (revealed.has(name)) {
      const next = new Map(revealed);
      next.delete(name);
      revealed = next;
      return;
    }
    try {
      const resp = await getSDKClient().platform.getSecret(name);
      revealed = new Map(revealed).set(name, fromB64(resp.secret));
    } catch (e) {
      revealErr = `Could not show the secret: ${e instanceof Error ? e.message : String(e)}`;
    }
  }

  // Mount-time load: the view has no reactive inputs, so onMount is both
  // correct and immune to an $effect re-running on unrelated state.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="Platform secrets" subtitle="Sealed platform credential store">
  {#snippet actions()}
    <GatedButton class="btn btn-primary btn-sm" allowed={canStore} reason="Your role cannot store secrets." onclick={() => { pMasked = true; showPut = true; }}>Store secret</GatedButton>
  {/snippet}
</PageHeader>

{#if loading}
  <div class="flex justify-center py-12" role="status" aria-label="Loading secrets"><span class="loading loading-spinner loading-lg motion-reduce:animate-none" aria-hidden="true"></span></div>
{:else if error}
  <Alert kind="error">
    <span>Could not load platform secrets: {error}</span>
    <button class="btn btn-sm" onclick={() => void load()}>Try again</button>
  </Alert>
{:else if status}
  <div class="flex flex-wrap gap-2 mb-4">
    <StatusBadge label={status.available ? "available" : "unavailable"} ok={status.available} />
    <StatusBadge label={`${status.total} secrets`} kind="neutral" />
  </div>
  {#if status.names.length === 0}
    <div class="card bg-base-200 max-w-md">
      <div class="card-body">
        <h2 class="card-title text-base">No secrets yet</h2>
        <p class="text-sm">Store a secret to seal it on this platform.</p>
      </div>
    </div>
  {:else}
    {#if revealErr}<Alert kind="error" class="mb-3"><span>{revealErr}</span></Alert>{/if}
    <div class="overflow-x-auto">
      <table class="table table-sm">
        <caption class="sr-only">Platform secrets</caption>
        <thead><tr><th scope="col">Name</th><th scope="col">Value</th><th scope="col"><span class="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {#each status.names as name (name)}
            <tr>
              <td class="font-mono">{name}</td>
              <td>
                <div class="flex items-center gap-2">
                  {#if revealed.has(name)}
                    <code class="font-mono text-sm break-all whitespace-pre-wrap select-all">{revealed.get(name)}</code>
                  {:else}
                    <span class="font-mono text-base-content/70" aria-hidden="true">••••••••</span>
                  {/if}
                  <GatedButton class="btn btn-ghost btn-xs" label={`${revealed.has(name) ? "Hide" : "Show"} secret ${name}`} allowed={canReveal} reason="Your role cannot read secret values." onclick={() => void toggleReveal(name)}>{revealed.has(name) ? "Hide" : "Show"}</GatedButton>
                </div>
              </td>
              <td class="text-right">
                <GatedButton class="btn btn-ghost btn-xs" label={`Reseal ${name}`} allowed={canReseal} reason="Your role cannot reseal secrets." onclick={() => void reseal(name)}>Reseal</GatedButton>
                <GatedButton class="btn btn-ghost btn-xs text-wax-text" label={`Delete ${name}`} allowed={canDelete} reason="Your role cannot delete secrets." onclick={() => { delErr = null; pendingDelete = name; }}>Delete</GatedButton>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}

{#if showPut}
  <Modal open={showPut} onClose={() => (showPut = false)} labelledby="store-secret-title">
      <h3 id="store-secret-title" class="text-lg font-semibold mb-4">Store secret</h3>
      {#if pErr}<Alert kind="error" class="mb-3"><span>{pErr}</span></Alert>{/if}
      <div class="space-y-3">
        <input class="input input-bordered w-full" aria-label="Name" placeholder="Name" bind:value={pName} />
        <textarea class={`textarea textarea-bordered w-full font-mono${pMasked ? " [-webkit-text-security:disc]" : ""}`} rows="4" aria-label="Secret value" placeholder="Secret value" autocomplete="off" spellcheck="false" data-masked={pMasked ? "true" : "false"} bind:value={pValue}></textarea>
        <button type="button" class="btn btn-ghost btn-xs" onclick={() => (pMasked = !pMasked)}>{pMasked ? "Show value" : "Hide value"}</button>
      </div>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (showPut = false)} disabled={busy}>Cancel</button>
        <button class="btn btn-primary" onclick={put} disabled={busy || pName === "" || pValue === ""}>Store secret</button>
      </div>
  </Modal>
{/if}

{#if pendingDelete !== null}
  <TypedConfirm
    open={pendingDelete !== null}
    action="Delete secret"
    name={pendingDelete}
    description="The sealed secret is removed from this platform. This cannot be undone."
    {busy}
    error={delErr}
    onConfirm={() => void confirmDelete()}
    onCancel={() => (pendingDelete = null)}
  />
{/if}
