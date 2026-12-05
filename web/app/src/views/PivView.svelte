<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import Alert from "$components/Alert.svelte";
  import type { BackendInfo, PIVSlotStatus } from "@go-xkms/sdk";

  let slots = $state<PIVSlotStatus[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let backends = $state<BackendInfo[] | null>(null);
  let backend = $state("");
  // Discovery needs backends:list; a piv:read role without it types the backend name.
  let discoveryDenied = $state(false);
  let typedBackend = $state("");
  let generation = 0;

  const focus = "focus-visible:outline-2 focus-visible:outline-offset-2";

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  function isForbidden(e: unknown): boolean {
    return typeof e === "object" && e !== null && (e as { status?: unknown }).status === 403;
  }

  function showTyped(): void {
    const name = typedBackend.trim();
    if (name === "") return;
    backend = name;
    void load();
  }

  async function load(): Promise<void> {
    const gen = ++generation;
    loading = true;
    error = null;
    try {
      if (backends === null && !discoveryDenied) {
        let list: BackendInfo[];
        try {
          list = (await getSDKClient().backends.list()).backends;
        } catch (e) {
          if (gen !== generation) return;
          if (!isForbidden(e)) throw e;
          discoveryDenied = true;
          list = [];
        }
        if (gen !== generation) return;
        if (!discoveryDenied) {
          backends = list;
          backend = list[0]?.id ?? "";
        }
      }
      const target = backend;
      if (target === "") {
        slots = [];
        return;
      }
      const resp = await getSDKClient().piv.listSlots(target);
      if (gen !== generation) return;
      slots = resp.slots;
    } catch (e) {
      if (gen === generation) error = message(e);
    } finally {
      if (gen === generation) loading = false;
    }
  }

  // Mount-time load: the view has no reactive inputs.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="PIV" subtitle="Smart-card PIV slots" />

{#if backends && backends.length > 0}
  <label class="form-control mb-4 max-w-xs">
    <span class="label-text">PIV backend</span>
    <select class="select select-bordered select-sm {focus}" bind:value={backend}
      onchange={(e) => {
        backend = e.currentTarget.value;
        void load();
      }}>
      {#each backends as b (b.id)}
        <option value={b.id}>{b.id} ({b.type})</option>
      {/each}
    </select>
  </label>
{:else if discoveryDenied}
  <form class="flex items-end gap-2 mb-4 max-w-md"
    onsubmit={(e) => {
      e.preventDefault();
      showTyped();
    }}>
    <label class="form-control grow">
      <span class="label-text">PIV backend name</span>
      <input class="input input-bordered input-sm {focus}" autocomplete="off" bind:value={typedBackend} />
    </label>
    <button type="submit" class="btn btn-sm {focus}" disabled={typedBackend.trim() === ""}>Show slots</button>
  </form>
{/if}

{#if loading}
  <div class="flex items-center justify-center gap-3 py-12" role="status" aria-label="Loading PIV slots">
    <span class="loading loading-spinner loading-lg motion-reduce:hidden" aria-hidden="true"></span>
    <span class="text-base-content/80">Loading PIV slots…</span>
  </div>
{:else if error}
  <Alert kind="error">
    <span>Could not load PIV slots: {error}. Check the card reader and the card, then try again.</span>
    <button class="btn btn-sm {focus}" onclick={() => void load()}>Try again</button>
  </Alert>
{:else if backend === "" && discoveryDenied}
  <EmptyState
    title="Enter a backend name."
    message="Your role cannot list backends (backends:list). Type the PIV backend name to view its slots."
  />
{:else if backend === ""}
  <EmptyState
    title="No backend is configured."
    message="Configure a backend on the server, then reload this page."
  />
{:else if slots.length === 0}
  <EmptyState
    title="No PIV slots reported."
    message="Insert a PIV card into the reader, then try again."
  />
  <div class="flex justify-center">
    <button class="btn btn-sm {focus}" onclick={() => void load()}>Try again</button>
  </div>
{:else}
  <ul class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4" aria-label="PIV slots">
    {#each slots as s (s.slot)}
      <li class="card bg-base-200">
        <div class="card-body p-4 gap-1">
          <div class="flex items-center justify-between gap-2">
            <h3 class="font-semibold">{s.slot} · {s.name}</h3>
            <div class="flex gap-1">
              {#if s.has_key}<span class="badge badge-success badge-sm">key</span>{/if}
              {#if s.has_cert}<span class="badge badge-info badge-sm">cert</span>{/if}
            </div>
          </div>
          <p class="text-xs text-base-content/80">{s.description}</p>
          {#if s.subject}<div class="text-xs mt-1">Subject: {s.subject}</div>{/if}
          {#if s.algorithm}<div class="text-xs">Algorithm: {s.algorithm}</div>{/if}
          {#if s.not_after}<div class="text-xs">Expires: {s.not_after}</div>{/if}
        </div>
      </li>
    {/each}
  </ul>
{/if}
