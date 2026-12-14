<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import DetailTabs from "$components/DetailTabs.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can, hasCapability } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { detailPath, pickTab, tenantAction, tenantTabs, type TenantTabId } from "$lib/access.ts";
  import type { TenantInfoResponse } from "@go-xkms/sdk";

  interface Props {
    id: string;
    tab?: string;
  }

  let { id, tab }: Props = $props();

  const tabs = $derived(tenantTabs(can, hasCapability));
  const active = $derived(pickTab(tabs, tab));
  // Derived values compare by value: a route change that only switches the
  // tab (a new props object, the same id) does not re-run the load below.
  const tenantId = $derived(id);
  const canView = $derived(active !== undefined);
  const quotasAct = $derived(tenantAction(can, "quotas"));
  const entitlementsAct = $derived(tenantAction(can, "entitlements"));
  const tpmAct = $derived(tenantAction(can, "tpm"));

  let tenant = $state<TenantInfoResponse | null>(null);
  let loadError = $state<string | null>(null);
  let busy = $state(false);
  let tpmMode = $state<string | null>(null);
  let tpmError = $state<string | null>(null);
  let tpmNext = $state("none");

  function select(next: TenantTabId): void {
    navigateTo(detailPath({ kind: "tenant", id, tab: next }));
  }

  async function loadTenant(target: string): Promise<void> {
    loadError = null;
    try {
      const got = (await getSDKClient().tenants.get(target)).tenant;
      if (target === id) {
        tenant = got;
      }
    } catch (e) {
      if (target === id) {
        loadError = (e as Error).message;
      }
    }
  }

  async function loadTPM(target: string): Promise<void> {
    tpmError = null;
    try {
      const mode = (await getSDKClient().tenants.getTPMMode(target)).mode;
      if (target === id) {
        tpmMode = mode;
        tpmNext = mode;
      }
    } catch (e) {
      if (target === id) {
        tpmError = (e as Error).message;
      }
    }
  }

  // Reload only when the tenant changes; load only what the role may read:
  // no tab open means no call.
  $effect(() => {
    const target = tenantId;
    tenant = null;
    loadError = null;
    tpmMode = null;
    tpmError = null;
    if (target !== "" && canView) {
      void loadTenant(target);
    }
  });

  $effect(() => {
    if (active === "tpm" && tpmMode === null && tpmError === null) {
      void loadTPM(tenantId);
    }
  });

  async function saveTPM(): Promise<void> {
    if (!tpmAct.allowed) {
      return;
    }
    busy = true;
    try {
      tpmMode = (await getSDKClient().tenants.setTPMMode(id, { tenant_id: id, mode: tpmNext })).mode;
      showToast("success", "TPM mode changed");
    } catch (e) {
      showToast("error", (e as Error).message);
    } finally {
      busy = false;
    }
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
    {#if !quotasAct.allowed}<Alert kind="info">{quotasAct.reason}</Alert>{/if}
    <button class="btn btn-primary btn-sm" disabled={!quotasAct.allowed} title={quotasAct.reason}>Save quotas</button>
  </section>
{:else if active === "entitlements"}
  <section data-testid="tenant-entitlements" class="space-y-2 max-w-md">
    {#if !entitlementsAct.allowed}<Alert kind="info">{entitlementsAct.reason}</Alert>{/if}
    <button class="btn btn-primary btn-sm" disabled={!entitlementsAct.allowed} title={entitlementsAct.reason}
      >Save entitlements</button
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
      {#if !tpmAct.allowed}<Alert kind="info">{tpmAct.reason}</Alert>{/if}
      <label class="form-control">
        <span class="label-text">New mode</span>
        <select class="select select-bordered select-sm" bind:value={tpmNext} disabled={!tpmAct.allowed}>
          <option value="none">none</option>
          <option value="shared">shared</option>
          <option value="vtpm">vtpm</option>
        </select>
      </label>
      <button
        class="btn btn-primary btn-sm"
        disabled={busy || !tpmAct.allowed || tpmNext === tpmMode}
        title={tpmAct.reason}
        onclick={saveTPM}>Change mode</button
      >
    {/if}
  </section>
{/if}
