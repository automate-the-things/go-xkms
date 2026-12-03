<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import Modal from "$components/Modal.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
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

  let pending = $state<string | null>(null);
  let pendingBackend = "";
  let typed = $state("");
  let busy = $state(false);
  let generation = 0;
  let shownBackend = "";

  const deleteReason = "Your role does not allow deleting PIV certificates (piv:delete).";
  const canDelete = $derived(can("piv", "delete"));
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
        shownBackend = "";
        return;
      }
      const resp = await getSDKClient().piv.listSlots(target);
      if (gen !== generation) return;
      slots = resp.slots;
      shownBackend = target;
    } catch (e) {
      if (gen === generation) error = message(e);
    } finally {
      if (gen === generation) loading = false;
    }
  }

  function askDelete(slot: string): void {
    if (!canDelete || shownBackend === "") return;
    typed = "";
    pendingBackend = shownBackend;
    pending = slot;
  }

  function closeDelete(): void {
    pending = null;
    pendingBackend = "";
    typed = "";
  }

  async function confirmDelete(): Promise<void> {
    const slot = pending;
    const target = pendingBackend;
    if (!canDelete || slot === null || typed !== slot || target === "") return;
    busy = true;
    try {
      await getSDKClient().piv.deleteCertificate(slot, target);
      showToast("success", `Certificate deleted from slot ${slot}.`);
      closeDelete();
      await load();
    } catch (e) {
      showToast(
        "error",
        `Could not delete the certificate in slot ${slot}: ${message(e)}. Unlock the card with its PIN and try again.`,
      );
    } finally {
      busy = false;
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
  <span id="piv-delete-reason" class="sr-only">{deleteReason}</span>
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
          {#if s.has_cert}
            <div class="card-actions justify-end mt-2">
              <button
                class="btn btn-error btn-outline btn-sm {focus}"
                aria-label="Delete certificate in slot {s.slot}"
                disabled={!canDelete}
                title={canDelete ? undefined : deleteReason}
                aria-describedby={canDelete ? undefined : "piv-delete-reason"}
                onclick={() => askDelete(s.slot)}>Delete certificate</button
              >
            </div>
          {/if}
        </div>
      </li>
    {/each}
  </ul>
{/if}

{#if pending !== null}
  <Modal open={true} onClose={closeDelete} labelledby="piv-delete-title">
    <h2 id="piv-delete-title" class="font-semibold text-lg">Delete certificate in slot {pending}</h2>
    <p class="py-2 text-sm">
      This removes the certificate from slot {pending}. The key stays on the card. This cannot be undone.
    </p>
    <label class="form-control gap-1">
      <span class="text-sm">Type {pending} to confirm</span>
      <input class="input input-bordered font-mono {focus}" autocomplete="off" bind:value={typed} />
    </label>
    <div class="modal-action">
      <button class="btn btn-ghost btn-sm {focus}" onclick={closeDelete}>Cancel</button>
      <button
        class="btn btn-error btn-sm {focus}"
        disabled={busy || typed !== pending}
        onclick={() => void confirmDelete()}>Delete certificate</button
      >
    </div>
  </Modal>
{/if}
