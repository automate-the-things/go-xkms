<script lang="ts">
  // Image signing keys: the key that signs each OCI repository's images and
  // OTA updates. A repository with no binding is signed by the tenant's
  // release key; resolve answers which key signs a given repository.
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import Modal from "$components/Modal.svelte";
  import Alert from "$components/Alert.svelte";
  import TypedConfirm from "$components/TypedConfirm.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { keyDetailPath, isSymmetric } from "$lib/keyDetailTabs.ts";
  import type { KeyInfo, SigningKeyBinding, SigningKeyResolution } from "@go-xkms/sdk";

  const RESOURCE = "attestation_signing_keys";

  let bindings = $state<SigningKeyBinding[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);

  // Keys that can sign: a symmetric key cannot, so it is never offered.
  let signers = $state<KeyInfo[]>([]);

  let showBind = $state(false);
  let bRepository = $state("");
  let bKeyId = $state("");
  // A listed signer is its backend and ID: an ID is unique only within a backend.
  let bSigner = $state("");
  const signerRef = (k: KeyInfo): string => JSON.stringify([k.backend, k.key_id]);
  let bBusy = $state(false);
  let bError = $state<string | null>(null);

  let rRepository = $state("");
  let rBusy = $state(false);
  let resolved = $state<SigningKeyResolution | null>(null);

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const resp = await getSDKClient().signingKeys.list();
      bindings = resp.bindings;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function loadSigners(): Promise<void> {
    if (!can("keys", "list")) return;
    try {
      // GET /keys names one backend: list each the daemon has, as the Keys
      // page does, and keep the keys the shared classifier says can sign.
      const client = getSDKClient();
      const { backends } = await client.backends.list();
      const lists = await Promise.all(backends.map((b) => client.keys.list(b.id)));
      signers = lists.flatMap((resp) => resp.keys).filter((k) => !isSymmetric(k));
    } catch {
      // Without the key list the dialog takes a typed key ID instead.
      signers = [];
    }
  }

  function openBind(): void {
    bRepository = "";
    bKeyId = "";
    bSigner = "";
    bError = null;
    showBind = true;
    void loadSigners();
  }

  async function bind(): Promise<void> {
    bBusy = true;
    bError = null;
    try {
      const signer = signers.length > 0 ? signers.find((k) => signerRef(k) === bSigner) : undefined;
      const keyId = signer?.key_id ?? bKeyId.trim();
      const backend = signer?.backend;
      const repository = bRepository.trim();
      await getSDKClient().signingKeys.set({
        repository,
        key_id: keyId,
        ...(backend ? { backend } : {}),
      });
      showToast("success", `${repository} is now signed by "${keyId}".`);
      showBind = false;
      await load();
    } catch (e) {
      bError = e instanceof Error ? e.message : String(e);
    } finally {
      bBusy = false;
    }
  }

  // Unbind changes which key signs a repository's images, so it asks for
  // the repository name before any SDK call.
  let pendingUnbind = $state<string | null>(null);
  let uBusy = $state(false);
  let uError = $state<string | null>(null);

  function askUnbind(repository: string): void {
    uError = null;
    pendingUnbind = repository;
  }

  async function unbind(): Promise<void> {
    if (pendingUnbind === null) return;
    const repository = pendingUnbind;
    uBusy = true;
    uError = null;
    try {
      await getSDKClient().signingKeys.delete(repository);
      showToast("success", `${repository} now uses the tenant release key.`);
      pendingUnbind = null;
      await load();
    } catch (e) {
      uError = e instanceof Error ? e.message : String(e);
    } finally {
      uBusy = false;
    }
  }

  async function resolveKey(): Promise<void> {
    rBusy = true;
    resolved = null;
    try {
      resolved = await getSDKClient().signingKeys.resolve(rRepository.trim());
    } catch (e) {
      showToast("error", e instanceof Error ? e.message : String(e));
    } finally {
      rBusy = false;
    }
  }

  onMount(() => {
    void load();
  });
</script>

<PageHeader
  title="Image signing keys"
  subtitle="The key that signs each repository's images and OTA updates"
>
  {#snippet actions()}
    {#if can(RESOURCE, "bind")}
      <button class="btn btn-primary btn-sm" onclick={openBind}>+ Bind</button>
    {/if}
  {/snippet}
</PageHeader>

{#if loading}
  <div class="flex justify-center py-12"><span class="loading loading-spinner loading-lg"></span></div>
{:else if error}
  <Alert kind="error"><span>{error}</span></Alert>
{:else}
  <div class="overflow-x-auto">
    <table class="table table-sm">
      <caption class="sr-only">Repository signing keys</caption>
      <thead>
        <tr>
          <th scope="col">Repository</th>
          <th scope="col">Key</th>
          <th scope="col">Backend</th>
          <th scope="col">Updated</th>
          <th scope="col"><span class="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {#each bindings as b (b.repository)}
          <tr>
            <td class="font-mono text-sm">{b.repository}</td>
            <td><a class="link" href={`#${keyDetailPath(b.key_id, undefined, undefined, b.backend || undefined)}`}>{b.key_id}</a></td>
            <td>{b.backend || "default"}</td>
            <td class="text-sm">{b.updated_at}</td>
            <td class="text-right">
              {#if can(RESOURCE, "bind")}
                <button
                  class="btn btn-ghost btn-xs text-wax-text"
                  aria-label={`Unbind ${b.repository}`}
                  onclick={() => askUnbind(b.repository)}
                >
                  Unbind
                </button>
              {/if}
            </td>
          </tr>
        {/each}
        {#if bindings.length === 0}
          <tr>
            <td colspan="5" class="text-center text-base-content/60 py-6">
              No repository has its own signing key; every repository is signed by the tenant release key.
            </td>
          </tr>
        {/if}
      </tbody>
    </table>
  </div>

  {#if can(RESOURCE, "get")}
    <section class="mt-6 space-y-2" aria-labelledby="resolve-title">
      <h2 id="resolve-title" class="font-semibold">Which key signs a repository?</h2>
      <div class="flex gap-2">
        <input
          class="input input-bordered input-sm w-full max-w-md"
          aria-label="Repository to resolve"
          placeholder="acme/app"
          bind:value={rRepository}
        />
        <button class="btn btn-sm" onclick={resolveKey} disabled={rBusy || rRepository.trim() === ""}>Resolve</button>
      </div>
      {#if resolved}
        <p class="text-sm" role="status">
          {resolved.repository} is signed by {resolved.key_id}{resolved.default
            ? ", the tenant release key"
            : ""}{resolved.backend ? ` (${resolved.backend})` : ""}.
        </p>
      {/if}
    </section>
  {/if}
{/if}

{#if showBind}
  <Modal open={showBind} onClose={() => (showBind = false)} labelledby="bind-signing-key-title">
    <h3 id="bind-signing-key-title" class="text-lg font-semibold mb-4">Bind a repository to a signing key</h3>
    {#if bError}<Alert kind="error" class="mb-3"><span>{bError}</span></Alert>{/if}
    <div class="space-y-3">
      <label class="form-control">
        <span class="label-text">Repository</span>
        <input class="input input-bordered" placeholder="acme/app" bind:value={bRepository} />
      </label>
      <label class="form-control">
        <span class="label-text">Signing key</span>
        {#if signers.length > 0}
          <select class="select select-bordered" bind:value={bSigner}>
            <option value="" disabled>Choose a key</option>
            {#each signers as k (signerRef(k))}
              <option value={signerRef(k)}>{k.key_id} ({k.algorithm}, {k.backend})</option>
            {/each}
          </select>
        {:else}
          <input class="input input-bordered" placeholder="Key ID" bind:value={bKeyId} />
        {/if}
      </label>
    </div>
    <div class="modal-action">
      <button class="btn btn-ghost" onclick={() => (showBind = false)} disabled={bBusy}>Cancel</button>
      <button
        class="btn btn-primary"
        onclick={bind}
        disabled={bBusy || bRepository.trim() === "" || (signers.length > 0 ? bSigner === "" : bKeyId.trim() === "")}
      >
        {#if bBusy}<span class="loading loading-spinner loading-xs"></span>{/if}
        Bind
      </button>
    </div>
  </Modal>
{/if}

{#if pendingUnbind !== null}
  <TypedConfirm
    open={pendingUnbind !== null}
    action="Unbind signing key"
    name={pendingUnbind}
    description={`Images and OTA updates for ${pendingUnbind} are signed by the tenant release key from now on.`}
    busy={uBusy}
    error={uError}
    onConfirm={() => void unbind()}
    onCancel={() => (pendingUnbind = null)}
  />
{/if}
