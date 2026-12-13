<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import Alert from "$components/Alert.svelte";
  import DetailTabs from "$components/DetailTabs.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can, hasCapability, sessionTenant } from "$stores/session.svelte.ts";
  import { showToast } from "$stores/toast.svelte.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { detailPath, pickTab, tenantAction, tenantTabs, type TenantTabId } from "$lib/access.ts";
  import {
    checkEntitlements,
    checkQuotas,
    emptyQuotaForm,
    entitlementFlags,
    entitlementFormFrom,
    entitlementLists,
    quotaFields,
    quotaFormFrom,
    type EntitlementForm,
    type FlagChoice,
    type QuotaForm,
  } from "$lib/tenantLimits.ts";
  import type { TenantInfoResponse } from "@go-xkms/sdk";

  interface Props {
    id: string;
    tab?: string;
  }

  let { id, tab }: Props = $props();

  const scope = $derived({ sessionTenant: sessionTenant(), target: id });
  const tabs = $derived(tenantTabs(can, hasCapability, scope));
  const active = $derived(pickTab(tabs, tab));
  // Derived values compare by value: a route change that only switches the
  // tab (a new props object, the same id) does not re-run the load below.
  const tenantId = $derived(id);
  const canView = $derived(active !== undefined);
  // The tenant itself is read only when the role may read it here (the
  // Overview rule); the TPM tab reads the mode alone.
  const canReadTenant = $derived(tabs.some((t) => t.id === "overview" && t.enabled));
  const quotasAct = $derived(tenantAction(can, "quotas", scope));
  const entitlementsAct = $derived(tenantAction(can, "entitlements", scope));
  const tpmAct = $derived(tenantAction(can, "tpm", scope));

  let tenant = $state<TenantInfoResponse | null>(null);
  let loadError = $state<string | null>(null);
  let busy = $state(false);
  let tpmMode = $state<string | null>(null);
  let tpmError = $state<string | null>(null);
  let tpmNext = $state("none");

  // No SDK call reads a tenant's quotas or entitlements: the forms start
  // with nothing stated and hold the server's answer after a save
  // (lib/tenantLimits.ts).
  let quotaForm = $state<QuotaForm>(emptyQuotaForm());
  let quotaSaved = $state<QuotaForm | null>(null);
  let quotaError = $state<string | null>(null);
  let quotaDone = $state(false);
  let entForm = $state<EntitlementForm>(entitlementFormFrom());
  let entSaved = $state<EntitlementForm | null>(null);
  let entError = $state<string | null>(null);
  let entDone = $state(false);

  const quotaCheck = $derived(checkQuotas(quotaForm, quotaSaved));
  const entCheck = $derived(checkEntitlements(entForm, entSaved));
  const quotaReason = $derived(quotasAct.allowed ? quotaCheck.reason : quotasAct.reason);
  const entReason = $derived(entitlementsAct.allowed ? entCheck.reason : entitlementsAct.reason);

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
    tpmNext = "none";
    busy = false;
    quotaForm = emptyQuotaForm();
    quotaSaved = null;
    quotaError = null;
    quotaDone = false;
    entForm = entitlementFormFrom();
    entSaved = null;
    entError = null;
    entDone = false;
    if (target !== "" && canView && canReadTenant) {
      void loadTenant(target);
    }
  });

  $effect(() => {
    if (active === "tpm" && tpmMode === null && tpmError === null) {
      void loadTPM(tenantId);
    }
  });

  function editQuota(key: keyof QuotaForm, value: string): void {
    quotaForm[key] = value;
    quotaDone = false;
  }

  function editEntitlement(edit: (form: EntitlementForm) => void): void {
    edit(entForm);
    entDone = false;
  }

  async function saveQuotas(): Promise<void> {
    const quotas = quotaCheck.value;
    if (!quotasAct.allowed || quotas === undefined) {
      return;
    }
    const target = id;
    busy = true;
    quotaError = null;
    quotaDone = false;
    try {
      const got = (await getSDKClient().tenants.updateQuotas(target, { tenant_id: target, quotas })).tenant;
      if (target === id) {
        quotaSaved = quotaFormFrom(got?.quotas ?? quotas);
        quotaForm = { ...quotaSaved };
        quotaDone = true;
      }
    } catch (e) {
      if (target === id) {
        quotaError = (e as Error).message;
      }
    } finally {
      if (target === id) {
        busy = false;
      }
    }
  }

  async function saveEntitlements(): Promise<void> {
    const entitlements = entCheck.value;
    if (!entitlementsAct.allowed || entitlements === undefined) {
      return;
    }
    const target = id;
    busy = true;
    entError = null;
    entDone = false;
    try {
      const got = (await getSDKClient().tenants.updateEntitlements(target, { tenant_id: target, entitlements }))
        .tenant;
      if (target === id) {
        entSaved = entitlementFormFrom(got?.entitlements ?? entitlements);
        entForm = entitlementFormFrom(got?.entitlements ?? entitlements);
        entDone = true;
      }
    } catch (e) {
      if (target === id) {
        entError = (e as Error).message;
      }
    } finally {
      if (target === id) {
        busy = false;
      }
    }
  }

  async function saveTPM(): Promise<void> {
    if (!tpmAct.allowed) {
      return;
    }
    // The result belongs to the tenant it was sent for: a reply that lands
    // after the route moved to another tenant is dropped.
    const target = id;
    busy = true;
    try {
      const mode = (await getSDKClient().tenants.setTPMMode(target, { tenant_id: target, mode: tpmNext })).mode;
      if (target !== id) {
        return;
      }
      tpmMode = mode;
      showToast("success", "TPM mode changed");
    } catch (e) {
      if (target === id) {
        showToast("error", (e as Error).message);
      }
    } finally {
      if (target === id) {
        busy = false;
      }
    }
  }
</script>

<PageHeader title={tenant?.name || id} subtitle="Tenant" />

<p class="mb-2"><a class="link text-sm" href="#/tenants">← Tenants</a></p>

<DetailTabs {tabs} {active} onselect={select} />

{#if active === undefined}
  <Alert kind="warning">Your role cannot view tenants.</Alert>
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
    {#if quotaError !== null}<Alert kind="error">{quotaError}</Alert>{/if}
    {#if quotaDone}<Alert kind="success">Quotas saved.</Alert>{/if}
    {#if quotaSaved === null}
      <p class="text-sm opacity-70">
        The server reports no current quotas: enter every one. Save replaces them all.
      </p>
    {/if}
    <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
      {#each quotaFields as f (f.key)}
        <label class="form-control">
          <span class="label-text">{f.label}</span>
          <input
            class="input input-bordered input-sm"
            type="number"
            min="0"
            step="1"
            value={quotaForm[f.key]}
            disabled={busy || !quotasAct.allowed}
            oninput={(e) => editQuota(f.key, e.currentTarget.value)}
          />
        </label>
      {/each}
    </div>
    <button
      class="btn btn-primary btn-sm"
      disabled={busy || quotaReason !== undefined}
      title={quotaReason}
      onclick={saveQuotas}>Save quotas</button
    >
    {#if quotasAct.allowed && quotaReason !== undefined}<p class="text-xs opacity-70">{quotaReason}</p>{/if}
  </section>
{:else if active === "entitlements"}
  <section data-testid="tenant-entitlements" class="space-y-2 max-w-md">
    {#if !entitlementsAct.allowed}<Alert kind="info">{entitlementsAct.reason}</Alert>{/if}
    {#if entError !== null}<Alert kind="error">{entError}</Alert>{/if}
    {#if entDone}<Alert kind="success">Entitlements saved.</Alert>{/if}
    <p class="text-sm opacity-70" data-testid="entitlements-replace-warning">
      The server has no read of a tenant's entitlements, so this form does not show the tenant's current ones.
      State every entitlement: Save replaces them all.
    </p>
    {#each entitlementFlags as f (f.key)}
      <label class="form-control">
        <span class="label-text">{f.label}</span>
        <select
          class="select select-bordered select-sm"
          value={entForm.flags[f.key]}
          disabled={busy || !entitlementsAct.allowed}
          onchange={(e) => {
            const v = e.currentTarget.value as FlagChoice;
            editEntitlement((form) => (form.flags[f.key] = v));
          }}
        >
          <option value="">Not stated</option>
          <option value="yes">Allowed</option>
          <option value="no">Not allowed</option>
        </select>
      </label>
    {/each}
    {#each entitlementLists as l (l.key)}
      <div class="form-control">
        <label class="label-text" for={`ent-${l.key}`}>{l.label}</label>
        <div class="flex items-center gap-2">
          <input
            id={`ent-${l.key}`}
            class="input input-bordered input-sm grow"
            type="text"
            placeholder="comma-separated"
            value={entForm.lists[l.key]}
            disabled={busy || !entitlementsAct.allowed || entForm.none[l.key]}
            oninput={(e) => {
              const v = e.currentTarget.value;
              editEntitlement((form) => (form.lists[l.key] = v));
            }}
          />
          <label class="label cursor-pointer gap-1">
            <input
              class="checkbox checkbox-sm"
              type="checkbox"
              aria-label={`${l.label}: none`}
              checked={entForm.none[l.key]}
              disabled={busy || !entitlementsAct.allowed}
              onchange={(e) => {
                const v = e.currentTarget.checked;
                editEntitlement((form) => (form.none[l.key] = v));
              }}
            />
            <span class="label-text">None</span>
          </label>
        </div>
      </div>
    {/each}
    <button
      class="btn btn-primary btn-sm"
      disabled={busy || entReason !== undefined}
      title={entReason}
      onclick={saveEntitlements}>Save entitlements</button
    >
    {#if entitlementsAct.allowed && entReason !== undefined}<p class="text-xs opacity-70">{entReason}</p>{/if}
  </section>
{/if}
