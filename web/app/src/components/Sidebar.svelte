<script lang="ts">
  import {
    LayoutDashboard,
    Server,
    Key,
    ShieldCheck,
    FileBadge,
    Landmark,
    Lock,
    KeyRound,
    CreditCard,
    TerminalSquare,
    Vault,
    FolderLock,
    Sparkles,
    Users,
    Building2,
    UsersRound,
    Split,
    Network,
    Settings,
    Fingerprint,
    Snowflake,
    ScrollText,
    LogIn,
    Cpu,
    Upload,
    ChevronDown,
  } from "lucide-svelte";
  import { visiblePlaces, expandedPlace, type PlaceId } from "$lib/nav.ts";
  import { routerStore, navigateTo, type RouteName } from "$stores/router.svelte.ts";
  import { can, hasCapability } from "$stores/session.svelte.ts";

  interface Props {
    /** On narrow screens the sidebar shows only while open. */
    open?: boolean;
    /** Called after an item is chosen, so a narrow-screen drawer can close. */
    onnavigate?: () => void;
  }
  let { open = false, onnavigate }: Props = $props();

  // Icon lookup keyed by the string names in nav.ts.
  const icons: Record<string, typeof LayoutDashboard> = {
    LayoutDashboard, Server, Key, ShieldCheck, FileBadge, Landmark, Lock,
    KeyRound, CreditCard, TerminalSquare, Vault, FolderLock, Sparkles,
    Users, Building2, UsersRound, Split, Network, Settings,
    Fingerprint, Snowflake, ScrollText, LogIn, Cpu, Upload,
  };

  // Items whose gates fail are hidden, not disabled; the route guard and the
  // server still reject direct access.
  const places = $derived(visiblePlaces(can, hasCapability));

  // A place the user opened stays open only while the route is unchanged.
  let chosen = $state<{ route: RouteName; id: PlaceId } | null>(null);
  const expanded = $derived(
    expandedPlace(
      routerStore.name,
      chosen && chosen.route === routerStore.name ? chosen.id : null,
      places,
    ),
  );
  const current = $derived(places.find((p) => p.items.some((i) => i.route === routerStore.name))?.id);

  function toggle(id: PlaceId): void {
    chosen = { route: routerStore.name, id };
  }

  function go(path: string): void {
    navigateTo(path);
    onnavigate?.();
  }
</script>

<aside
  class="{open ? 'flex' : 'hidden'} md:flex flex-col w-60 shrink-0 bg-base-200 h-full overflow-y-auto border-r border-base-300"
>
  <div class="p-4 text-lg font-semibold tracking-tight">xKMS Console</div>
  <nav class="px-2 pb-6" aria-label="Primary">
    <ul class="flex flex-col gap-0.5">
      {#each places as p (p.id)}
        {@const PlaceIcon = icons[p.icon] ?? Server}
        {@const isOpen = expanded === p.id}
        <li>
          <button
            type="button"
            class="w-full flex items-center gap-2 rounded-md px-2 py-1.5 text-sm font-medium hover:bg-base-300 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
            class:text-primary={current === p.id}
            aria-expanded={isOpen}
            aria-controls="nav-place-{p.id}"
            aria-current={current === p.id ? "true" : undefined}
            onclick={() => toggle(p.id)}
          >
            <PlaceIcon size={18} aria-hidden="true" />
            <span class="flex-1 text-left">{p.label}</span>
            <ChevronDown
              size={14}
              aria-hidden="true"
              class="transition-transform motion-reduce:transition-none {isOpen ? 'rotate-180' : ''}"
            />
          </button>
          {#if isOpen}
            <ul id="nav-place-{p.id}" class="menu menu-sm w-full gap-0.5 pl-4" aria-label={p.label}>
              {#each p.items as item (item.route)}
                {@const Icon = icons[item.icon] ?? Server}
                <li>
                  <button
                    type="button"
                    class="flex items-center gap-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
                    class:menu-active={routerStore.name === item.route}
                    aria-current={routerStore.name === item.route ? "page" : undefined}
                    onclick={() => go(item.path)}
                  >
                    <Icon size={16} aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                </li>
              {/each}
            </ul>
          {/if}
        </li>
      {/each}
    </ul>
  </nav>
</aside>
