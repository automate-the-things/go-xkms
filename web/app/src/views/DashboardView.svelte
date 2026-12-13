<script lang="ts">
  import { onMount } from "svelte";
  import PageHeader from "$components/PageHeader.svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { can, hasCapability, sessionStore } from "$stores/session.svelte.ts";
  import { XkmsApiError } from "@go-xkms/sdk";
  import type { ListBackendsResponse } from "@go-xkms/sdk";

  type TileId = "keys" | "certs" | "backends";
  type TileState = { status: "loading" | "ready" | "error"; count: number; error: string };

  interface TileDef {
    id: TileId;
    label: string;
    noun: string;
    href: string;
    // Key and certificate lists are per backend, so their counts need the backend list.
    perBackend: boolean;
    fetch: () => Promise<number>;
  }

  let backendsCall: Promise<ListBackendsResponse> | null = null;
  function listBackends(): Promise<ListBackendsResponse> {
    backendsCall ??= getSDKClient().backends.list();
    return backendsCall;
  }

  async function sumAcrossBackends(count: (backend: string) => Promise<number>): Promise<number> {
    const { backends } = await listBackends();
    const totals = await Promise.all(backends.map((b) => count(b.id)));
    return totals.reduce((a, b) => a + b, 0);
  }

  // A count needs only pagination.total: ask for one record, not every one.
  const TOTAL_ONLY = { page: 1, page_size: 1 };

  const TILES: TileDef[] = [
    {
      id: "keys",
      label: "Keys",
      noun: "keys",
      href: "#/keys",
      perBackend: true,
      fetch: () =>
        sumAcrossBackends(async (backend) => {
          const r = await getSDKClient().keys.list(backend, TOTAL_ONLY);
          return r.pagination?.total ?? r.keys.length;
        }),
    },
    {
      id: "certs",
      label: "Certificates",
      noun: "certificates",
      href: "#/certs",
      perBackend: true,
      fetch: () =>
        sumAcrossBackends(async (backend) => {
          const r = await getSDKClient().certs.list(backend, TOTAL_ONLY);
          return r.pagination?.total ?? r.certificates.length;
        }),
    },
    {
      id: "backends",
      label: "Backends",
      noun: "backends",
      href: "#/backends",
      perBackend: false,
      fetch: async () => {
        const r = await listBackends();
        return r.pagination?.total ?? r.backends.length;
      },
    },
  ];

  const CREATE_KEY_REASON = "Your role cannot generate keys. Ask an administrator for the keys:create permission.";

  // Permissions come from /auth/me, which may resolve after the dashboard mounts.
  const sessionReady = $derived(sessionStore.me !== null);
  const visible = $derived(TILES.filter((t) => can(t.id, "list")));
  const canListBackends = $derived(can("backends", "list"));
  const canCreateKey = $derived(can("keys", "create"));
  const clustered = $derived(hasCapability("cluster"));

  // Operational status comes from the readiness probe (GET /health/ready),
  // which aggregates the dependency checks; GET /health always answers
  // "healthy" and is read only for the version.
  type Health = { status: string; version?: string };
  let health = $state<Health | null>(null);
  let healthError = $state<string | null>(null);
  let healthLoading = $state(true);
  let tiles = $state<Record<string, TileState>>({});
  const started = new Set<TileId>();

  const healthy = $derived(health !== null && ["ok", "healthy", "pass"].includes(health.status.toLowerCase()));
  const healthLabel = $derived(
    healthy ? "Healthy" : health?.status.toLowerCase() === "unhealthy" ? "Unhealthy" : "Degraded",
  );
  const emptySystem = $derived(tiles.keys?.status === "ready" && tiles.keys.count === 0);

  function blocked(t: TileDef): boolean {
    return t.perBackend && !canListBackends;
  }

  function message(e: unknown): string {
    return e instanceof Error ? e.message : String(e);
  }

  // readiness resolves the probe's status; a 503 is the server's answer that
  // a check failed, not a failure to reach it.
  async function readiness(): Promise<string> {
    try {
      return (await getSDKClient().health.ready()).status;
    } catch (e) {
      if (e instanceof XkmsApiError && e.status === 503) return "unhealthy";
      throw e;
    }
  }

  async function version(): Promise<string | undefined> {
    try {
      return (await getSDKClient().health.health()).version;
    } catch {
      return undefined;
    }
  }

  async function loadHealth(): Promise<void> {
    healthLoading = true;
    healthError = null;
    try {
      const [status, v] = await Promise.all([readiness(), version()]);
      health = { status, version: v };
    } catch (e) {
      health = null;
      healthError = message(e);
    } finally {
      healthLoading = false;
    }
  }

  async function loadTile(t: TileDef): Promise<void> {
    try {
      tiles[t.id] = { status: "ready", count: await t.fetch(), error: "" };
    } catch (e) {
      tiles[t.id] = { status: "error", count: 0, error: message(e) };
    }
  }

  // Fetch each tile once, as soon as the session grants it.
  $effect(() => {
    for (const t of visible) {
      if (started.has(t.id) || blocked(t)) continue;
      started.add(t.id);
      void loadTile(t);
    }
  });

  onMount(() => {
    void loadHealth();
  });
</script>

<PageHeader title="Dashboard" subtitle="Service health and what your role can manage" />

<section class="card bg-base-200 mb-6" aria-labelledby="overview-health-title">
  <div class="card-body gap-3">
    <h2 id="overview-health-title" class="card-title text-base">Service health</h2>
    {#if healthLoading}
      <p role="status" class="flex items-center gap-2 text-base-content">
        <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
        Checking service health…
      </p>
    {:else if healthError !== null}
      <div role="alert" class="alert alert-error">
        <span>
          Could not reach the health check: {healthError}. Check that the server is running, then try again.
        </span>
        <button type="button" class="btn btn-sm" onclick={() => void loadHealth()}>Check again</button>
      </div>
    {:else if health !== null}
      <div class="flex flex-wrap items-center gap-3">
        <span class="badge {healthy ? 'badge-success' : healthLabel === 'Unhealthy' ? 'badge-error' : 'badge-warning'} font-medium">
          {healthLabel}
        </span>
        {#if health.version}
          <span class="text-sm text-base-content">Version {health.version}</span>
        {/if}
        <span class="text-sm text-base-content">{clustered ? "Clustered deployment" : "Standalone deployment"}</span>
      </div>
      {#if !healthy}
        <p class="text-sm text-base-content">
          The service reports "{health.status}". Some operations may fail; check the server logs, then reload this page.
        </p>
      {/if}
    {/if}
  </div>
</section>

{#if !sessionReady && sessionStore.error}
  <!-- The shell shows the load failure and its Retry above. -->
  <p class="text-base-content">Your permissions could not be loaded.</p>
{:else if !sessionReady}
  <p role="status" class="text-base-content">Loading your permissions…</p>
{:else if visible.length === 0}
  <p class="text-base-content">
    Your role has no keys, certificates or backends to show. Ask an administrator if you need access.
  </p>
{:else}
  <div class="grid grid-cols-1 sm:grid-cols-3 gap-4">
    {#each visible as t (t.id)}
      {@const s = tiles[t.id] ?? { status: "loading", count: 0, error: "" }}
      <section class="card bg-base-200" aria-labelledby={`overview-tile-${t.id}`}>
        <div class="card-body gap-2">
          <h2 id={`overview-tile-${t.id}`} class="text-sm font-medium text-base-content">{t.label}</h2>
          {#if blocked(t)}
            <p class="text-sm text-base-content">
              Counting {t.noun} needs the backends:list permission. Ask an administrator if you need it.
            </p>
          {:else if s.status === "loading"}
            <p role="status" class="text-sm text-base-content">Loading {t.noun}…</p>
          {:else if s.status === "error"}
            <p class="text-sm text-wax-text">Could not load {t.noun}: {s.error}. Reload the page to try again.</p>
          {:else}
            <p class="text-3xl font-semibold text-base-content">{s.count}</p>
            <a class="link link-primary text-sm focus-visible:outline focus-visible:outline-2" href={t.href}>View {t.noun}</a>
          {/if}
        </div>
      </section>
    {/each}
  </div>
{/if}

{#if emptySystem}
  <section class="card bg-base-200 mt-6" aria-labelledby="overview-next-title">
    <div class="card-body gap-3">
      <h2 id="overview-next-title" class="card-title text-base">Get started</h2>
      <p class="text-base-content">No keys yet. Generate your first key to start signing and encrypting.</p>
      <div>
        {#if canCreateKey}
          <a class="btn btn-primary btn-sm" href="#/keys">Generate a key</a>
        {:else}
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled
            title={CREATE_KEY_REASON}
            aria-describedby="overview-create-key-reason">Generate a key</button
          >
          <p id="overview-create-key-reason" class="text-sm text-base-content mt-2">{CREATE_KEY_REASON}</p>
        {/if}
      </div>
    </div>
  </section>
{/if}
