<script lang="ts">
  import { onMount } from "svelte";
  import { Search } from "lucide-svelte";
  import { getSDKClient } from "$stores/sdkClient.ts";
  import { navigateTo } from "$stores/router.svelte.ts";
  import { can, hasCapability } from "$stores/session.svelte.ts";
  import { navEntries, loadListEntries, filterEntries, type SearchEntry } from "$lib/search.ts";

  interface Props {
    onclose: () => void;
  }
  let { onclose }: Props = $props();

  const debounceMs = 150;

  let input: HTMLInputElement | undefined = $state();
  let text = $state("");
  let query = $state("");
  let listEntries = $state<SearchEntry[]>([]);
  let active = $state(0);
  let returnFocus: HTMLElement | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const entries = $derived([...navEntries(can, hasCapability), ...listEntries]);
  const results = $derived(filterEntries(entries, query));

  onMount(() => {
    returnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    input?.focus();
    let live = true;
    void loadListEntries(getSDKClient(), can, hasCapability).then((rows) => {
      if (live) listEntries = rows;
    });
    return () => {
      live = false;
      clearTimeout(timer);
    };
  });

  function close(): void {
    onclose();
    returnFocus?.focus();
  }

  function oninput(): void {
    clearTimeout(timer);
    timer = setTimeout(() => {
      query = text;
      active = 0;
    }, debounceMs);
  }

  function choose(entry: SearchEntry | undefined): void {
    if (!entry) return;
    onclose();
    navigateTo(entry.path);
  }

  function onkeydown(e: KeyboardEvent): void {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (results.length > 0) active = (active + 1) % results.length;
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (results.length > 0) active = (active - 1 + results.length) % results.length;
    } else if (e.key === "Enter") {
      e.preventDefault();
      choose(results[active]);
    }
  }
</script>

<div class="fixed inset-0 z-50 flex items-start justify-center bg-base-content/30 pt-[15vh] px-4">
  <button type="button" class="absolute inset-0 cursor-default" tabindex="-1" aria-label="Close search" onclick={close}></button>
  <div
    role="dialog"
    aria-modal="true"
    aria-label="Search"
    class="relative w-full max-w-xl rounded-lg border border-base-300 bg-base-100 shadow-xl"
  >
    <div class="flex items-center gap-2 border-b border-base-300 px-3">
      <Search size={16} aria-hidden="true" />
      <input
        bind:this={input}
        bind:value={text}
        {oninput}
        {onkeydown}
        type="text"
        role="combobox"
        aria-label="Search"
        aria-expanded="true"
        aria-controls="command-search-results"
        aria-activedescendant={results.length > 0 ? `command-search-${active}` : undefined}
        aria-autocomplete="list"
        autocomplete="off"
        placeholder="Search places, pages, keys, certificates, devices and users"
        class="h-12 w-full bg-transparent text-sm outline-none"
      />
    </div>
    <ul id="command-search-results" role="listbox" aria-label="Results" class="max-h-80 overflow-y-auto p-1">
      {#each results as entry, i}
        <li
          id="command-search-{i}"
          role="option"
          aria-selected={i === active}
          class="flex cursor-pointer items-baseline justify-between gap-3 rounded-md px-3 py-2 text-sm"
          class:bg-base-300={i === active}
          onmousemove={() => (active = i)}
          onclick={() => choose(entry)}
          onkeydown={() => {}}
        >
          <span class={entry.kind === "page" || entry.kind === "place" ? "" : "font-id"}>{entry.label}</span>
          <span class="text-xs text-base-content/70">{entry.detail}</span>
        </li>
      {:else}
        <li class="px-3 py-2 text-sm text-base-content/70">No matches.</li>
      {/each}
    </ul>
  </div>
</div>
