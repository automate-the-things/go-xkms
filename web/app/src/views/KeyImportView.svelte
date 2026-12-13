<script lang="ts">
  // Import page of the Keys place (#/import, keys import permission): wrapped
  // key material goes through the existing import wizard; a FROST key package
  // is imported on the FROST page, so this page links there when FROST is on.
  import PageHeader from "$components/PageHeader.svelte";
  import ImportWizard from "$components/keys/ImportWizard.svelte";
  import Alert from "$components/Alert.svelte";
  import { can, hasCapability } from "$stores/session.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";

  let showWizard = $state(false);
  let imported = $state(false);

  // The key list first lists backends (backends:list), then each backend's
  // keys (keys:list); a role without both stays here with the confirmation.
  function onImported(): void {
    if (can("backends", "list") && can("keys", "list")) {
      navigateTo("/keys");
      return;
    }
    imported = true;
  }
</script>

<PageHeader title="Import" subtitle="Bring existing key material into a backend" />

<div class="grid gap-6 lg:grid-cols-2">
  <section class="card bg-base-100 border border-base-300" aria-labelledby="import-material-title">
    <div class="card-body space-y-3">
      <h2 id="import-material-title" class="font-semibold">Key material</h2>
      <p class="text-sm">
        Wrap key material under a backend's import wrapping key and import it as a new key.
      </p>
      <button
        class="btn btn-primary btn-sm w-fit"
        onclick={() => {
          imported = false;
          showWizard = true;
        }}>Import key material</button
      >
      {#if imported}
        <Alert kind="success"><span>Key imported. Your role cannot open the key list, so it is not shown here.</span></Alert>
      {/if}
    </div>
  </section>

  <section class="card bg-base-100 border border-base-300" aria-labelledby="import-frost-title">
    <div class="card-body space-y-3">
      <h2 id="import-frost-title" class="font-semibold">FROST key package</h2>
      <p class="text-sm">Import one participant's FROST threshold key package.</p>
      {#if hasCapability("frost")}
        <a class="btn btn-sm w-fit" href="#/frost">Import a FROST key package</a>
      {:else}
        <p class="text-sm text-base-content/60">FROST is not enabled on this server.</p>
      {/if}
    </div>
  </section>
</div>

{#if showWizard}
  <ImportWizard onClose={() => (showWizard = false)} {onImported} />
{/if}
