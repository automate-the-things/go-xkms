<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import DetailTabs from "$components/DetailTabs.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can, hasCapability } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { action, detailPath, pickTab, tenantTabs, type TenantTabId } from "$lib/access.ts";
  import type { TenantEntitlements, TenantInfoResponse, TenantQuotas } from "@go-xkms/sdk";

  interface Props {
    id: string;
    tab?: string;
  }

  let { id, tab }: Props = $props();

  const tabs = $derived(tenantTabs(can, hasCapability));
  const active = $derived(pickTab(tabs, tab));
  const updateAct = $derived(action(can, "tenants", "update"));

  const quotaFields: (keyof TenantQuotas)[] = [
    "max_databases",
    "max_raft_groups",
    "max_replicas_per_group",
    "max_total_replicas",
    "max_collections",
    "max_keys",
    "max_storage_bytes",
    "max_database_size_bytes",
    "max_users",
    "max_roles",
    "max_certificates",
    "max_backups",
    "max_vector_dims",
    "max_ts_metrics",
    "system_barrier_quota",
    "max_dedicated_wal_groups",
  ];

  function zeroQuotas(): TenantQuotas {
    const q = {} as TenantQuotas;
    for (const f of quotaFields) {
      q[f] = 0;
    }
    return q;
  }

  let tenant = $state<TenantInfoResponse | null>(null);
  let loadError = $state<string | null>(null);
  let busy = $state(false);
  let quotas = $state<TenantQuotas>(zeroQuotas());
  let ent = $state<TenantEntitlements>({
    allow_dedicated_raft: false,
    allow_volume_storage: false,
    allow_system_managed_barrier: false,
    allow_dedicated_wal: false,
  });
  let tpmMode = $state<string | null>(null);
  let tpmError = $state<string | null>(null);
  let tpmNext = $state("none");

  function select(next: TenantTabId): void {
    navigateTo(detailPath({ kind: "tenant", id, tab: next }));
  }

  async function loadTenant(): Promise<void> {
    loadError = null;
    try {
      tenant = (await getSDKClient().tenants.get(id)).tenant;
    } catch (e) {
      loadError = (e as Error).message;
    }
  }

  async function loadTPM(): Promise<void> {
    tpmError = null;
    try {
      tpmMode = (await getSDKClient().tenants.getTPMMode(id)).mode;
      tpmNext = tpmMode;
    } catch (e) {
      tpmError = (e as Error).message;
    }
  }

  // Load only what the role may read: no tab open means no call.
  $effect(() => {
    const target = id;
    tenant = null;
    tpmMode = null;
    if (target !== "" && active !== undefined) {
      void loadTenant();
    }
  });

  $effect(() => {
    if (active === "tpm" && tpmMode === null && tpmError === null) {
      void loadTPM();
    }
  });

  async function run(label: string, fn: () => Promise<unknown>): Promise<void> {
    if (!updateAct.allowed) {
      return;
    }
    busy = true;
    try {
      await fn();
      showToast("success", label);
    } catch (e) {
      showToast("error", (e as Error).message);
    } finally {
      busy = false;
    }
  }

  function saveQuotas(): Promise<void> {
    return run("Quotas saved", () =>
      getSDKClient().tenants.updateQuotas(id, { tenant_id: id, quotas: $state.snapshot(quotas) }),
    );
  }

  function saveEntitlements(): Promise<void> {
    return run("Entitlements saved", () =>
      getSDKClient().tenants.updateEntitlements(id, { tenant_id: id, entitlements: $state.snapshot(ent) }),
    );
  }

  function saveTPM(): Promise<void> {
    return run("TPM mode changed", async () => {
      tpmMode = (await getSDKClient().tenants.setTPMMode(id, { tenant_id: id, mode: tpmNext })).mode;
    });
  }
</script>

<PageHeader title={tenant?.name || id} subtitle="Tenant" />

<p class="mb-2"><a class="link text-sm" href="#/tenants">← Tenants</a></p>

<DetailTabs {tabs} {active} onselect={select} />

{#if active === undefined}
  <Alert kind="warning">Your role cannot view tenants.</Alert>
{:else if loadError !== null}
  <Alert kind="error">{loadError}</Alert>
{:else if tenant === null}
  <p class="text-sm opacity-70">Loading…</p>
{:else if active === "overview"}
  <section data-testid="tenant-overview">
    <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
      <dt class="font-semibold">ID</dt><dd>{tenant.id}</dd>
      <dt class="font-semibold">Name</dt><dd>{tenant.name ?? "—"}</dd>
      <dt class="font-semibold">Status</dt><dd>{tenant.sealed ? "Sealed" : "Unsealed"}</dd>
      <dt class="font-semibold">Isolation</dt><dd>{tenant.isolation_type ?? "—"}</dd>
      <dt class="font-semibold">Created</dt><dd>{tenant.created_at ?? "—"}</dd>
      <dt class="font-semibold">Updated</dt><dd>{tenant.updated_at ?? "—"}</dd>
    </dl>
  </section>
{:else if active === "quotas"}
  <section data-testid="tenant-quotas" class="space-y-2 max-w-xl">
    <p class="text-sm">Saving replaces every quota of the tenant with the values below.</p>
    {#if !updateAct.allowed}<Alert kind="info">{updateAct.reason}</Alert>{/if}
    <div class="grid grid-cols-2 gap-2">
      {#each quotaFields as f (f)}
        <label class="form-control">
          <span class="label-text text-xs">{f}</span>
          <input
            type="number"
            min="0"
            class="input input-bordered input-sm"
            bind:value={quotas[f]}
            disabled={!updateAct.allowed}
          />
        </label>
      {/each}
    </div>
    <button class="btn btn-primary btn-sm" disabled={busy || !updateAct.allowed} title={updateAct.reason} onclick={saveQuotas}
      >Save quotas</button
    >
  </section>
{:else if active === "entitlements"}
  <section data-testid="tenant-entitlements" class="space-y-2 max-w-md">
    <p class="text-sm">Saving replaces the tenant's entitlements with the values below.</p>
    {#if !updateAct.allowed}<Alert kind="info">{updateAct.reason}</Alert>{/if}
    <label class="label cursor-pointer justify-start gap-2">
      <input type="checkbox" class="checkbox checkbox-sm" bind:checked={ent.allow_dedicated_raft} disabled={!updateAct.allowed} />
      <span class="label-text">Dedicated Raft groups</span>
    </label>
    <label class="label cursor-pointer justify-start gap-2">
      <input type="checkbox" class="checkbox checkbox-sm" bind:checked={ent.allow_volume_storage} disabled={!updateAct.allowed} />
      <span class="label-text">Volume storage</span>
    </label>
    <label class="label cursor-pointer justify-start gap-2">
      <input
        type="checkbox"
        class="checkbox checkbox-sm"
        bind:checked={ent.allow_system_managed_barrier}
        disabled={!updateAct.allowed}
      />
      <span class="label-text">System-managed barrier</span>
    </label>
    <label class="label cursor-pointer justify-start gap-2">
      <input type="checkbox" class="checkbox checkbox-sm" bind:checked={ent.allow_dedicated_wal} disabled={!updateAct.allowed} />
      <span class="label-text">Dedicated WAL</span>
    </label>
    <button
      class="btn btn-primary btn-sm"
      disabled={busy || !updateAct.allowed}
      title={updateAct.reason}
      onclick={saveEntitlements}>Save entitlements</button
    >
  </section>
{:else if active === "tpm"}
  <section data-testid="tenant-tpm" class="space-y-2 max-w-md">
    {#if tpmError !== null}
      <Alert kind="error">{tpmError}</Alert>
    {:else if tpmMode === null}
      <p class="text-sm opacity-70">Loading…</p>
    {:else}
      <p class="text-sm">TPM mode: <strong data-testid="tpm-mode">{tpmMode}</strong></p>
      {#if !updateAct.allowed}<Alert kind="info">{updateAct.reason}</Alert>{/if}
      <label class="form-control">
        <span class="label-text">New mode</span>
        <select class="select select-bordered select-sm" bind:value={tpmNext} disabled={!updateAct.allowed}>
          <option value="none">none</option>
          <option value="shared">shared</option>
          <option value="vtpm">vtpm</option>
        </select>
      </label>
      <button
        class="btn btn-primary btn-sm"
        disabled={busy || !updateAct.allowed || tpmNext === tpmMode}
        title={updateAct.reason}
        onclick={saveTPM}>Change mode</button
      >
    {/if}
  </section>
{/if}
