<script lang="ts">
  // The top bar's tenant switcher (row 2483): a select when the session can
  // see more than one tenant, the tenant's name alone otherwise.
  import { Building2 } from "@lucide/svelte";
  import { tenantLabel } from "$lib/tenant.ts";
  import { tenantStore, switchTenant } from "$stores/tenant.svelte.ts";

  const choices = $derived(tenantStore.choices);
</script>

{#if choices.length > 1}
  <label class="inline-flex items-center gap-1 text-sm" data-testid="tenant-switcher">
    <Building2 size={16} aria-hidden="true" />
    <span class="sr-only">Tenant</span>
    <select
      class="select select-ghost select-sm"
      value={tenantStore.activeId}
      onchange={(e) => switchTenant((e.currentTarget as HTMLSelectElement).value)}
    >
      {#each choices as id (id)}
        <option value={id}>{tenantLabel(tenantStore.tenants, id)}</option>
      {/each}
    </select>
  </label>
{:else if choices.length === 1}
  <span class="inline-flex items-center gap-1 text-sm text-base-content/70" data-testid="tenant-switcher">
    <Building2 size={16} aria-hidden="true" />
    <span class="sr-only">Tenant:</span>
    {tenantLabel(tenantStore.tenants, choices[0] ?? "")}
  </span>
{/if}
