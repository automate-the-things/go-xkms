<script lang="ts" generics="T extends string">
  import type { AccessTab } from "$lib/access.ts";

  interface Props {
    tabs: AccessTab<T>[];
    active: T | undefined;
    onselect: (id: T) => void;
  }

  let { tabs, active, onselect }: Props = $props();
</script>

<!-- Tabs the role cannot open stay visible but disabled, with the reason as
     their title, so the user learns why rather than wondering where it went. -->
<div role="tablist" class="tabs tabs-bordered mb-4">
  {#each tabs as t (t.id)}
    <button
      type="button"
      role="tab"
      class="tab"
      class:tab-active={t.id === active}
      aria-selected={t.id === active}
      aria-disabled={!t.enabled}
      disabled={!t.enabled}
      title={t.enabled ? undefined : t.reason}
      data-tab={t.id}
      onclick={() => onselect(t.id)}
    >
      {t.label}
    </button>
  {/each}
</div>
