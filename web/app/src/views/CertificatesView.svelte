<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import DataTable from "$components/DataTable.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import { certTabPath, formatCertDate } from "$lib/certDetail.ts";
  import { certExpiry, sortByExpiry } from "$lib/certExpiry.ts";
  import { listAllCerts, type BackendCert } from "$lib/certList.ts";

  let certs = $state<BackendCert[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);

  const columns = [
    { key: "key_id", label: "Key ID" },
    { key: "backend", label: "Backend" },
    { key: "subject", label: "Subject" },
    { key: "issuer", label: "Issuer" },
    { key: "state", label: "State" },
    { key: "not_after", label: "Expires" },
  ];

  const now = new Date();
  const certKey = (backend: unknown, keyId: unknown): string => `${String(backend)}\u0000${String(keyId)}`;
  const rows = $derived(sortByExpiry(certs).map((c) => ({ ...c, not_after: formatCertDate(c.not_after) })));
  const expiryById = $derived(new Map(certs.map((c) => [certKey(c.backend, c.key_id), certExpiry(c.not_after, now)])));

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      // GET /certs needs a backend: list each backend and read every page.
      certs = await listAllCerts(getSDKClient());
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  function open(row: Record<string, unknown>): void {
    if (typeof row.key_id !== "string") return;
    navigateTo(certTabPath(row.key_id, "overview", String(row.backend ?? "")));
  }

  // Mount-time load: the view has no reactive inputs, so onMount is both
  // correct and immune to an $effect re-running on unrelated state.
  onMount(() => {
    void load();
  });
</script>

<PageHeader title="Certificates" subtitle="Stored certificates and chains" />

{#if loading}
  <div class="flex justify-center py-12"><span class="loading loading-spinner loading-lg"></span></div>
{:else if error}
  <Alert kind="error"><span>{error}</span></Alert>
{:else}
  <DataTable
    {columns}
    {rows}
    emptyMessage="No certificates stored."
    onRowClick={open}
    caption="Stored certificates, soonest expiry first"
    lead={expiryCell}
    leadColumn="state"
  />
{/if}

{#snippet expiryCell(row: Record<string, unknown>)}
  {@const e = expiryById.get(certKey(row.backend, row.key_id))}
  {#if e}<span class={e.textClass}>{e.label}</span>{/if}
{/snippet}
