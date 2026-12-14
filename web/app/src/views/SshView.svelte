<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import Modal from "$components/Modal.svelte";
  import Alert from "$components/Alert.svelte";
  import GatedButton from "$components/GatedButton.svelte";
  import TypedConfirm from "$components/TypedConfirm.svelte";
  import { can } from "$stores/session.svelte.ts";
  import type { SSHKey } from "@go-xkms/sdk";

  let keys = $state<SSHKey[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);
  let busy = $state(false);
  let showGen = $state(false);

  let gScope = $state("user");
  let gOwner = $state("");
  let gName = $state("");
  let gAlgorithm = $state("ed25519");
  let gErr = $state<string | null>(null);

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const resp = await getSDKClient().ssh.listKeys();
      keys = resp.items;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  async function generate(): Promise<void> {
    busy = true;
    gErr = null;
    try {
      await getSDKClient().ssh.generateKey({
        scope: gScope,
        owner: gOwner,
        name: gName,
        algorithm: gAlgorithm,
      });
      showToast("success", `SSH key "${gName}" generated.`);
      showGen = false;
      gName = ""; gOwner = "";
      await load();
    } catch (e) {
      gErr = e instanceof Error ? e.message : String(e);
    } finally {
      busy = false;
    }
  }

  const canGenerate = $derived(can("ssh", "write"));
  const canDelete = $derived(can("ssh", "delete"));

  // Delete asks for the key's name before any SDK call.
  let pendingDelete = $state<SSHKey | null>(null);
  let delErr = $state<string | null>(null);

  async function confirmDelete(): Promise<void> {
    if (!pendingDelete) return;
    const k = pendingDelete;
    busy = true;
    delErr = null;
    try {
      await getSDKClient().ssh.deleteKey(k.scope, k.owner, k.name);
      showToast("success", `SSH key "${k.name}" deleted.`);
      pendingDelete = null;
      await load();
    } catch (e) {
      delErr = `Could not delete the SSH key: ${e instanceof Error ? e.message : String(e)}. Try again, or delete it with xkmsctl ssh.`;
    } finally {
      busy = false;
    }
  }

  // Mount-time load: the view has no reactive inputs, so onMount is both
  // correct and immune to an $effect re-running on unrelated state.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="SSH" subtitle="SSH keys managed by xKMS">
  {#snippet actions()}
    <GatedButton class="btn btn-primary btn-sm" allowed={canGenerate} reason="Your role cannot generate SSH keys." onclick={() => (showGen = true)}>Generate key</GatedButton>
  {/snippet}
</PageHeader>

{#if loading}
  <div class="flex justify-center py-12" role="status" aria-label="Loading SSH keys"><span class="loading loading-spinner loading-lg motion-reduce:animate-none" aria-hidden="true"></span></div>
{:else if error}
  <Alert kind="error">
    <span>Could not load SSH keys: {error}</span>
    <button class="btn btn-sm" onclick={() => void load()}>Try again</button>
  </Alert>
{:else}
  {#if keys.length === 0}
    <div class="card bg-base-200 max-w-md">
      <div class="card-body">
        <h2 class="card-title text-base">No SSH keys yet</h2>
        <p class="text-sm">Generate a key to sign in with the xkey client.</p>
      </div>
    </div>
  {:else}
    <div class="overflow-x-auto">
      <table class="table table-sm">
        <caption class="sr-only">SSH keys</caption>
        <thead>
          <tr>
            <th scope="col">Scope</th><th scope="col">Owner</th><th scope="col">Name</th>
            <th scope="col">Algorithm</th><th scope="col">Fingerprint</th><th scope="col"><span class="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {#each keys as k (k.scope + k.owner + k.name)}
            <tr>
              <td>{k.scope}</td>
              <td>{k.owner}</td>
              <td class="font-mono">{k.name}</td>
              <td>{k.algorithm}</td>
              <td class="font-mono text-xs break-all">{k.fingerprint}</td>
              <td class="text-right">
                <GatedButton class="btn btn-ghost btn-xs text-wax-text" label={`Delete ${k.name}`} allowed={canDelete} reason="Your role cannot delete SSH keys." onclick={() => { delErr = null; pendingDelete = k; }}>Delete</GatedButton>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  <Alert kind="info" class="mt-6">
    <span>
      Known-hosts and authorized-keys management are available via
      <code class="font-mono">xkmsctl ssh</code>. xKMS stores these keys and
      signs authentication challenges with them; it never opens an SSH session
      itself. Connect with the <strong>xkey</strong> client (or any SSH client
      via the xkey agent) and add this server as a backend — the private key
      stays in the vault.
    </span>
  </Alert>
{/if}

{#if showGen}
  <Modal open={showGen} onClose={() => (showGen = false)} labelledby="generate-ssh-title">
      <h3 id="generate-ssh-title" class="text-lg font-semibold mb-4">Generate key</h3>
      {#if gErr}<Alert kind="error" class="mb-3"><span>{gErr}</span></Alert>{/if}
      <div class="space-y-3">
        <input class="input input-bordered w-full" aria-label="Scope" placeholder="Scope (e.g. user)" bind:value={gScope} />
        <input class="input input-bordered w-full" aria-label="Owner" placeholder="Owner" bind:value={gOwner} />
        <input class="input input-bordered w-full" aria-label="Name" placeholder="Name" bind:value={gName} />
        <select class="select select-bordered w-full" aria-label="Algorithm" bind:value={gAlgorithm}>
          <option>ed25519</option><option>ecdsa-p256</option><option>ecdsa-p384</option><option>rsa</option>
        </select>
      </div>
      <div class="modal-action">
        <button class="btn btn-ghost" onclick={() => (showGen = false)} disabled={busy}>Cancel</button>
        <button class="btn btn-primary" onclick={generate} disabled={busy || gName === "" || gOwner === ""}>Generate key</button>
      </div>
  </Modal>
{/if}

{#if pendingDelete}
  <TypedConfirm
    open={pendingDelete !== null}
    action="Delete SSH key"
    name={pendingDelete.name}
    description={`The key ${pendingDelete.scope}/${pendingDelete.owner}/${pendingDelete.name} is destroyed; clients that sign in with it stop working. This cannot be undone.`}
    {busy}
    error={delErr}
    onConfirm={() => void confirmDelete()}
    onCancel={() => (pendingDelete = null)}
  />
{/if}
