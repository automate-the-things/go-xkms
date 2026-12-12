<script lang="ts">
  // Key safety in the Keys place: the usage of every key and data key that
  // carries a usage limit, from GET /safety/report. A key's limit is set
  // with xkmsctl or PUT /keys/{id}/safety.
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import { safetyReport, type SafetyItem, type SafetyReport } from "$lib/keyCrypto.ts";

  let loading = $state(true);
  let error = $state<string | null>(null);
  let report = $state<SafetyReport | null>(null);

  const items = $derived<SafetyItem[]>(report?.all_items ?? []);

  function plural(n: number, one: string, many: string): string {
    return `${n} ${n === 1 ? one : many}`;
  }

  function used(used: number, max: number | undefined): string {
    return max ? `${used} / ${max}` : String(used);
  }

  async function load(): Promise<void> {
    loading = true;
    error = null;
    try {
      report = await safetyReport();
    } catch (e) {
      error = e instanceof Error ? e.message : String(e);
    } finally {
      loading = false;
    }
  }

  onMount(() => {
    void load();
  });
</script>

<PageHeader title="Key safety" subtitle="Usage of each key and data key against its limit">
  {#snippet actions()}
    <button class="btn btn-sm" onclick={load} disabled={loading}>Refresh</button>
  {/snippet}
</PageHeader>

{#if loading}
  <div class="flex justify-center py-12"><span class="loading loading-spinner loading-lg"></span></div>
{:else if error}
  <Alert kind="error"><span>{error}</span></Alert>
{:else if report}
  <p class="text-sm mb-4">
    {plural(report.total_keys, "key", "keys")}, {plural(report.total_deks, "data key", "data keys")} tracked;
    keys {report.keys_at_warning} at warning, {report.keys_at_critical} at critical; data keys
    {report.deks_at_warning} at warning, {report.deks_at_critical} at critical.
  </p>
  {#if items.length === 0}
    <p class="text-sm text-base-content/60">No key or data key is tracked for usage limits.</p>
  {:else}
    <div class="overflow-x-auto">
      <table class="table table-sm">
        <caption class="sr-only">Key usage against limits</caption>
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">Type</th>
            <th scope="col">Usage</th>
            <th scope="col">Status</th>
            <th scope="col">Operations</th>
            <th scope="col">Bytes</th>
          </tr>
        </thead>
        <tbody>
          {#each items as item (item.type + "/" + item.path)}
            <tr>
              <td class="font-mono text-xs">{item.path}</td>
              <td>{item.type}</td>
              <td>{`${item.usage_percent}%`}</td>
              <td>
                <span
                  class="badge badge-sm"
                  class:badge-error={item.status === "critical"}
                  class:badge-warning={item.status === "warning"}>{item.status}</span
                >
              </td>
              <td>{used(item.operations_used, item.max_operations)}</td>
              <td>{used(item.bytes_used, item.max_bytes)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
{/if}
