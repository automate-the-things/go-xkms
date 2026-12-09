<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import DataTable from "$components/DataTable.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import Alert from "$components/Alert.svelte";
  import { certTabPath } from "$lib/certDetail.ts";
  import type { CertificateInfo } from "@go-xkms/sdk";

  let certs = $state<CertificateInfo[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(true);

  const columns = [
    { key: "key_id", label: "Key ID" },
    { key: "subject", label: "Subject" },
    { key: "issuer", label: "Issuer" },
    { key: "not_after", label: "Expires" },
  ];

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      const resp = await getSDKClient().certs.list();
      certs = resp.certificates;
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  function open(row: Record<string, unknown>): void {
    if (typeof row.key_id !== "string") return;
    navigateTo(certTabPath(row.key_id, "overview"));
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
    rows={certs.map((c) => ({ ...c }))}
    emptyMessage="No certificates stored."
    onRowClick={open}
    caption="Stored certificates"
  />
{/if}
