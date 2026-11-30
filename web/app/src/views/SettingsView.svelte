<script lang="ts">
  import PageHeader from "$components/PageHeader.svelte";
  import StatusBadge from "$components/StatusBadge.svelte";
  import EmptyState from "$components/EmptyState.svelte";
  import Alert from "$components/Alert.svelte";
  import { sessionStore, loadSession } from "$stores/session.svelte.ts";
  import { themeStore, setTheme } from "$stores/theme.svelte.ts";

  const caps = $derived(Object.entries(sessionStore.capabilities));
  const focus = "focus-visible:outline-2 focus-visible:outline-offset-2";
</script>

<PageHeader title="Settings" subtitle="Your session and how the console looks" />

<div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
  <section class="card bg-base-200" aria-labelledby="settings-session-title">
    <div class="card-body">
      <h2 id="settings-session-title" class="card-title text-base">Session</h2>
      {#if sessionStore.loading}
        <div class="flex items-center gap-3" role="status" aria-label="Loading session">
          <span class="loading loading-spinner loading-sm motion-reduce:hidden" aria-hidden="true"></span>
          <span class="text-base-content/80">Loading session…</span>
        </div>
      {:else if sessionStore.error}
        <Alert kind="error">
          <span>Could not load your session: {sessionStore.error}. Sign in again if it has expired, or reload it.</span>
          <button class="btn btn-sm {focus}" onclick={() => void loadSession()}>Reload session</button>
        </Alert>
      {:else if sessionStore.me === null}
        <EmptyState title="You are not signed in." message="Sign in to see your session and roles." />
      {:else}
        <dl class="text-sm space-y-1">
          <div class="flex justify-between gap-4"><dt class="text-base-content/80">User</dt><dd>{sessionStore.username}</dd></div>
          <div class="flex justify-between gap-4"><dt class="text-base-content/80">Display name</dt><dd>{sessionStore.displayName}</dd></div>
          <div class="flex justify-between gap-4"><dt class="text-base-content/80">Roles</dt><dd>{sessionStore.roles.join(", ") || "—"}</dd></div>
        </dl>
        <div class="card-actions justify-end">
          <button class="btn btn-ghost btn-sm {focus}" onclick={() => void loadSession()}>Reload session</button>
        </div>
      {/if}
    </div>
  </section>

  <section class="card bg-base-200" aria-labelledby="settings-appearance-title">
    <div class="card-body">
      <h2 id="settings-appearance-title" class="card-title text-base">Appearance</h2>
      <div class="join" role="group" aria-label="Theme">
        <button
          class="btn btn-sm join-item {focus}"
          class:btn-active={themeStore.theme === "xkms-dark"}
          aria-pressed={themeStore.theme === "xkms-dark"}
          onclick={() => setTheme("xkms-dark")}>Dark</button
        >
        <button
          class="btn btn-sm join-item {focus}"
          class:btn-active={themeStore.theme === "xkms-light"}
          aria-pressed={themeStore.theme === "xkms-light"}
          onclick={() => setTheme("xkms-light")}>Light</button
        >
      </div>
    </div>
  </section>

  <section class="card bg-base-200 lg:col-span-2" aria-labelledby="settings-caps-title">
    <div class="card-body">
      <h2 id="settings-caps-title" class="card-title text-base">Server capabilities</h2>
      <div class="flex flex-wrap gap-2">
        {#each caps as [name, wired] (name)}
          <StatusBadge label={name} ok={wired} />
        {/each}
        {#if caps.length === 0}
          <span class="text-sm text-base-content/80">No capability information.</span>
        {/if}
      </div>
    </div>
  </section>
</div>
