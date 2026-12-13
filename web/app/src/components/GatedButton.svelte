<script module lang="ts">
  let nextId = 0;
</script>

<script lang="ts">
  import type { Snippet } from "svelte";

  // A button the caller's role may not be allowed to use: when not allowed it
  // is disabled and carries the reason in its title and aria-describedby.
  interface Props {
    allowed: boolean;
    reason: string;
    onclick: () => void;
    disabled?: boolean;
    class?: string;
    label?: string;
    children: Snippet;
  }
  let { allowed, reason, onclick, disabled = false, class: cls = "btn btn-sm", label, children }: Props = $props();

  const reasonId = `gated-reason-${++nextId}`;
</script>

<button
  type="button"
  class={cls}
  aria-label={label}
  disabled={!allowed || disabled}
  title={allowed ? undefined : reason}
  aria-describedby={allowed ? undefined : reasonId}
  onclick={() => {
    if (allowed && !disabled) onclick();
  }}
>{@render children()}</button>{#if !allowed}<span id={reasonId} class="sr-only">{reason}</span>{/if}
