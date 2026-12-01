<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import type { BackendCapabilities, BackendInfo } from "@go-xkms/sdk";

  let backends = $state<BackendInfo[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);

  let selected = $state<BackendInfo | null>(null);
  let detailId = $state<string | null>(null);
  let detailError = $state<string | null>(null);
  let detailLoading = $state(false);
  // Only the latest details request may update the panel.
  let detailGen = 0;

  const readReason = "Your role does not allow reading backend details (backends:read).";
  const canRead = $derived(can("backends", "read"));

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const resp = await getSDKClient().backends.list();
      backends = resp.backends;
    } catch (e) {
      error = message(e);
    } finally {
      loading = false;
    }
  }

  async function showDetails(id: string): Promise<void> {
    if (!canRead) return;
    const gen = ++detailGen;
    detailId = id;
    selected = null;
    detailError = null;
    detailLoading = true;
    try {
      const info = await getSDKClient().backends.get(id);
      if (gen === detailGen) selected = info;
    } catch (e) {
      if (gen === detailGen) detailError = message(e);
    } finally {
      if (gen === detailGen) detailLoading = false;
    }
  }

  function capabilityNames(c: BackendCapabilities | undefined): string[] {
    if (!c) return [];
    return Object.entries(c)
      .filter(([, on]) => on === true)
      .map(([name]) => name);
  }

  // Mount-time load: the view has no reactive inputs.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="Backends" subtitle="Crypto backends this server is configured with" />

{#if loading}
  <div class="flex items-center justify-center gap-3 py-12" role="status" aria-label="Loading backends">
    <span class="loading loading-spinner loading-lg motion-reduce:hidden" aria-hidden="true"></span>
    <span class="text-base-content/80">Loading backends…</span>
  </div>
{:else if error}
  <Alert kind="error">
    <span>Could not load backends: {error}. Check that the server is reachable, then try again.</span>
    <button class="btn btn-sm focus-visible:outline-2 focus-visible:outline-offset-2" onclick={() => void load()}>Try again</button>
  </Alert>
{:else if backends.length === 0}
  <EmptyState
    title="No backends configured."
    message="Add a backend to the server configuration and restart the server; it then appears here."
  />
{:else}
  <span id="backends-read-reason" class="sr-only">{readReason}</span>
  <div class="overflow-x-auto rounded-box border border-base-300 bg-base-100">
    <table class="table">
      <caption class="sr-only">Configured crypto backends</caption>
      <thead>
        <tr><th scope="col">ID</th><th scope="col">Type</th><th scope="col">Hardware-backed</th><th scope="col"><span class="sr-only">Actions</span></th></tr>
      </thead>
      <tbody>
        {#each backends as b (b.id)}
          <tr>
            <td class="font-mono">{b.id}</td>
            <td>{b.type}</td>
            <td>{b.hardware_backed ? "yes" : "no"}</td>
            <td class="text-right">
              <button
                class="btn btn-ghost btn-sm focus-visible:outline-2 focus-visible:outline-offset-2"
                aria-label="Show details for {b.id}"
                disabled={!canRead}
                title={canRead ? undefined : readReason}
                aria-describedby={canRead ? undefined : "backends-read-reason"}
                onclick={() => void showDetails(b.id)}>Show details</button
              >
            </td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>

  {#if detailId}
    <section class="card bg-base-200 mt-6" aria-labelledby="backend-detail-title">
      <div class="card-body">
        <h2 id="backend-detail-title" class="card-title text-base">{detailId} details</h2>
        {#if detailLoading}
          <p role="status" class="text-base-content/80">Loading details…</p>
        {:else if detailError}
          <Alert kind="error">
            <span>Could not load {detailId}: {detailError}. Refresh the list; the backend may have been removed.</span>
          </Alert>
        {:else if selected}
          {@const names = capabilityNames(selected.capabilities)}
          {#if names.length === 0}
            <p class="text-base-content/80">This backend reports no capabilities.</p>
          {:else}
            <ul class="flex flex-wrap gap-2" aria-label="Capabilities">
              {#each names as name (name)}
                <li class="badge badge-outline">{name}</li>
              {/each}
            </ul>
          {/if}
        {/if}
      </div>
    </section>
  {/if}
{/if}
