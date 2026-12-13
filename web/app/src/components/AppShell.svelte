<script lang="ts">
  import { Sun, Moon, LogOut, Menu, Search } from "@lucide/svelte";
  import { untrack } from "svelte";
  import Sidebar from "./Sidebar.svelte";
  import CommandSearch from "./CommandSearch.svelte";
  import TenantSwitcher from "./TenantSwitcher.svelte";
  import SealMark from "./SealMark.svelte";
  import { tenantStore, loadTenants, clearTenants } from "$stores/tenant.svelte.ts";
  import { themeStore, toggleTheme } from "$stores/theme.svelte.ts";
  import { sessionStore, clearSession } from "$stores/session.svelte.ts";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import {
    authStore,
    endSession,
    readRefreshToken,
  } from "@go-xkms/svelte-auth";
  import { showToast } from "$stores/toast.svelte.ts";

  interface Props {
    children: import("svelte").Snippet;
  }
  let { children }: Props = $props();

  // The narrow-screen navigation drawer.
  let navOpen = $state(false);

  let searchOpen = $state(false);

  // The switcher and seal mark follow the signed-in session.
  $effect(() => {
    if (sessionStore.me !== null) {
      untrack(() => void loadTenants());
    }
  });

  function onWindowKeydown(e: KeyboardEvent): void {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      searchOpen = true;
    }
  }

  async function logout(): Promise<void> {
    try {
      await getSDKClient().auth.logout(readRefreshToken() ?? undefined);
    } catch {
      // Logout is best-effort: the server may already have expired the
      // session. Local teardown proceeds regardless.
    }
    endSession();
    clearSession();
    clearTenants();
    navigateTo("/login");
    showToast("info", "Signed out.");
    // authStore is read so the shell re-renders on the status change.
    void authStore.status;
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#if searchOpen}
  <CommandSearch onclose={() => (searchOpen = false)} />
{/if}

<div class="flex h-screen w-screen overflow-hidden">
  <Sidebar open={navOpen} onnavigate={() => (navOpen = false)} />
  <div class="flex-1 flex flex-col overflow-hidden">
    <header class="h-14 shrink-0 flex items-center justify-end gap-2 px-4 border-b border-base-300 bg-base-100">
      <button
        type="button"
        class="btn btn-ghost btn-sm btn-square md:hidden mr-auto"
        aria-label="Menu"
        aria-expanded={navOpen}
        onclick={() => (navOpen = !navOpen)}
      >
        <Menu size={18} aria-hidden="true" />
      </button>
      <button
        type="button"
        class="btn btn-ghost btn-sm mr-auto"
        aria-label="Search"
        aria-keyshortcuts="Control+K Meta+K"
        title="Search (Ctrl K)"
        onclick={() => (searchOpen = true)}
      >
        <Search size={16} aria-hidden="true" />
        <span class="hidden sm:inline text-base-content/70">Search</span>
        <kbd class="kbd kbd-sm hidden sm:inline-flex">Ctrl K</kbd>
      </button>
      <TenantSwitcher />
      <SealMark state={tenantStore.sealState} />
      <span class="text-sm text-base-content/70">{sessionStore.displayName}</span>
      <button
        class="btn btn-ghost btn-sm btn-square"
        aria-label="Toggle theme"
        onclick={toggleTheme}
      >
        {#if themeStore.theme === "xkms-dark"}<Sun size={18} />{:else}<Moon size={18} />{/if}
      </button>
      <button class="btn btn-ghost btn-sm" onclick={logout}>
        <LogOut size={16} /> Sign out
      </button>
    </header>
    <main class="flex-1 overflow-y-auto p-6">
      {@render children()}
    </main>
  </div>
</div>
